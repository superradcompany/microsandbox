//! C-ABI FFI layer for the microsandbox Go SDK.
//!
//! # Calling convention
//!
//! Most exported `msb_*` functions take a caller-provided output buffer
//! (`*mut u8`, `size_t`) into which a null-terminated UTF-8 JSON document is
//! written on success. Owned-response entry points such as `msb_fs_list_owned`
//! instead write an exact-size Rust-owned allocation through output slots; Go
//! copies it and releases it with `msb_agent_free_bytes`. The return value is:
//!
//!   - `NULL` on success.
//!   - A heap-allocated, null-terminated C string containing a JSON-encoded
//!     error on failure. The Go side MUST free this with `msb_free_string`.
//!
//! The error JSON shape is `{"kind":"<kind>","message":"<text>"}` where
//! `<kind>` is one of the strings listed in `error_kind`. This lets the Go
//! side map back to a typed `microsandbox.Error`.
//!
//! # Handles
//!
//! Sandboxes crossing the boundary are identified by opaque `u64` handles.
//! The Rust side owns the underlying resources in a global registry; the Go
//! side stores the `u64` and must call `msb_sandbox_close` when done.
//! Volumes are referenced by name only (they're persistent disk state, not
//! running processes).
//!
//! # Threading
//!
//! A single multi-threaded Tokio runtime is created lazily the first time an
//! async operation is invoked (`OnceLock`). The runtime outlives the process.
//! The handle registry is protected by an `RwLock` — concurrent calls from Go
//! goroutines are safe.

// Every `pub unsafe extern "C"` boundary function carries the same implicit
// contract (caller-provided buffer or owned output slots, valid C strings,
// owned handles) covered once in the module-level docs above; per-function
// `# Safety` blocks would be repetitive without adding signal.
#![allow(clippy::missing_safety_doc)]

mod capabilities;
mod context;
mod creation_progress;
mod exec_adapter;
mod exec_options;
mod execution_result;
mod ffi_error;
mod fs_handle;
mod fs_metadata;
mod jobs;
mod owned_response;
mod persistent_resource;
mod provider;
mod resize;
mod resize_operations;
mod resource;
mod restore;
mod rlimit;
#[cfg(feature = "local")]
mod secret_store;
mod service;
mod setup;
mod snapshot_objects;
mod storage;
mod volume_fs;

use std::{
    collections::HashMap,
    ffi::{CStr, CString},
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::raw::{c_char, c_uchar},
    path::PathBuf,
    sync::{
        Arc, OnceLock, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use base64::Engine;
#[cfg(feature = "local")]
use microsandbox::sandbox::all_sandbox_metrics_local;
use microsandbox::{
    AgentBridge, Checkpoint as Snapshot, LogLevel, MicrosandboxError, RegistryAuth, Sandbox,
    SnapshotReference, UnsupportedReason, UpperVerifyStatus, configured_context,
    logs::{LogOptions, LogSource},
    sandbox::{
        DeploymentProfile, PullPolicy, SecurityProfile,
        exec::{ExecControl, ExecEvent, ExecHandle, ExecSink, Rlimit},
        fs::{FsReadStream, FsWriteSink},
        ssh::{SftpClient, SshClient, SshServer, SshStdioStream},
    },
    snapshot::{SaveOpts, SnapshotFormat, SnapshotScope},
    volume::{Volume, VolumeBuilder, VolumeKind},
};
use microsandbox_network::secrets::config::SecretViolationAction;
use tokio::io::AsyncWriteExt;
use tokio::runtime::Runtime;
use tokio_stream::StreamExt as _;
use tokio_util::sync::CancellationToken;

use crate::{
    exec_options::{ExecOpts, configure_exec_options, decode_exec_stdin},
    fs_metadata::{fs_entry_json, fs_metadata_json},
    rlimit::decode_go_rlimits,
};

// ---------------------------------------------------------------------------
// Runtime singleton
// ---------------------------------------------------------------------------

fn rt() -> &'static Runtime {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        builder.enable_all();
        // A cdylib loaded into a Go program inherits Go's SIGPIPE
        // disposition; a vectored write on a Rust worker (e.g. from
        // third-party TCP/TLS clients) would otherwise kill the host
        // process. Block SIGPIPE on the runtime's threads so closed-peer
        // writes surface as EPIPE. Child spawns unblock SIGPIPE in pre_exec.
        #[cfg(unix)]
        {
            builder.on_thread_start(|| unsafe {
                let mut set: libc::sigset_t = std::mem::zeroed();
                if libc::sigemptyset(&mut set) == 0 && libc::sigaddset(&mut set, libc::SIGPIPE) == 0
                {
                    let rc = libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
                    debug_assert_eq!(rc, 0);
                }
            });
        }
        builder.build().expect("failed to build tokio runtime")
    })
}

// ---------------------------------------------------------------------------
// Handle registry
//
// A live `Sandbox` (the Rust type, post-`connect()`) is stored behind an
// `Arc` so FFI calls can borrow it without holding the registry lock for
// the duration of an async operation.
// ---------------------------------------------------------------------------

type Handle = u64;

// Each ID namespace gets its own counter. This keeps sandbox handles, exec
// handles, and cancel ids numerically distinguishable in logs and avoids
// surprising readers who assume a single namespace.
static NEXT_SANDBOX_HANDLE: AtomicU64 = AtomicU64::new(1);
static NEXT_EXEC_HANDLE: AtomicU64 = AtomicU64::new(1);
static NEXT_AGENT_HANDLE: AtomicU64 = AtomicU64::new(1);
static NEXT_SSH_SERVER_HANDLE: AtomicU64 = AtomicU64::new(1);
static NEXT_SSH_CLIENT_HANDLE: AtomicU64 = AtomicU64::new(1);
static NEXT_SFTP_HANDLE: AtomicU64 = AtomicU64::new(1);
static NEXT_CANCEL_ID: AtomicU64 = AtomicU64::new(1);

fn registry() -> &'static RwLock<HashMap<Handle, std::sync::Arc<Sandbox>>> {
    static REG: OnceLock<RwLock<HashMap<Handle, std::sync::Arc<Sandbox>>>> = OnceLock::new();
    REG.get_or_init(|| RwLock::new(HashMap::new()))
}

fn register(sandbox: Sandbox) -> Result<Handle, FfiError> {
    let h = NEXT_SANDBOX_HANDLE.fetch_add(1, Ordering::Relaxed);
    registry()
        .write()
        .map_err(|_| FfiError::internal("sandbox registry lock poisoned"))?
        .insert(h, std::sync::Arc::new(sandbox));
    Ok(h)
}

fn get(handle: Handle) -> Result<std::sync::Arc<Sandbox>, FfiError> {
    registry()
        .read()
        .map_err(|_| FfiError::internal("sandbox registry lock poisoned"))?
        .get(&handle)
        .cloned()
        .ok_or_else(|| FfiError::invalid_handle(handle))
}

fn remove(handle: Handle) -> Result<Option<std::sync::Arc<Sandbox>>, FfiError> {
    Ok(registry()
        .write()
        .map_err(|_| FfiError::internal("sandbox registry lock poisoned"))?
        .remove(&handle))
}

// ---------------------------------------------------------------------------
// Exec handle registry
//
// Streaming exec sessions are stored by u64 handle so Go can call
// msb_exec_recv / msb_exec_close without holding a Sandbox reference.
// ExecHandle is !Send because of the UnboundedReceiver, so we wrap it in
// a Mutex to satisfy the RwLock<HashMap<…>> bound.
// ---------------------------------------------------------------------------

// Exec handles and their cloneable controls share one registry entry. Receive
// and wait operations lock only the handle, while signal/kill/resize clone the
// control without waiting for a blocked receive. Keeping both in one entry
// gives registration and removal a single lifecycle boundary.
struct ExecState {
    handle: std::sync::Mutex<ExecHandle>,
    control: ExecControl,
}

type ExecEntry = std::sync::Arc<ExecState>;

fn exec_registry() -> &'static RwLock<HashMap<Handle, ExecEntry>> {
    static EXEC_REG: OnceLock<RwLock<HashMap<Handle, ExecEntry>>> = OnceLock::new();
    EXEC_REG.get_or_init(|| RwLock::new(HashMap::new()))
}

// Stdin sinks keyed by the same exec_handle u64. ExecSink.write/close are &self,
// so Arc suffices — no Mutex needed for concurrent writes.
type StdinEntry = std::sync::Arc<ExecSink>;

fn stdin_registry() -> &'static RwLock<HashMap<Handle, StdinEntry>> {
    static STDIN_REG: OnceLock<RwLock<HashMap<Handle, StdinEntry>>> = OnceLock::new();
    STDIN_REG.get_or_init(|| RwLock::new(HashMap::new()))
}

fn register_stdin(handle: Handle, sink: ExecSink) -> Result<(), FfiError> {
    stdin_registry()
        .write()
        .map_err(|_| FfiError::internal("stdin registry lock poisoned"))?
        .insert(handle, std::sync::Arc::new(sink));
    Ok(())
}

fn get_stdin(handle: Handle) -> Result<StdinEntry, FfiError> {
    stdin_registry()
        .read()
        .map_err(|_| FfiError::internal("stdin registry lock poisoned"))?
        .get(&handle)
        .cloned()
        .ok_or_else(|| {
            FfiError::invalid_argument(
                "exec session has no stdin pipe (start with stdin_pipe=true)",
            )
        })
}

fn remove_stdin(handle: Handle) {
    let _ = stdin_registry().write().map(|mut r| r.remove(&handle));
}

fn register_exec(handle: ExecHandle) -> Result<Handle, FfiError> {
    let h = NEXT_EXEC_HANDLE.fetch_add(1, Ordering::Relaxed);
    let control = handle.control();
    exec_registry()
        .write()
        .map_err(|_| FfiError::internal("exec registry lock poisoned"))?
        .insert(
            h,
            std::sync::Arc::new(ExecState {
                handle: std::sync::Mutex::new(handle),
                control,
            }),
        );
    Ok(h)
}

fn get_exec(handle: Handle) -> Result<ExecEntry, FfiError> {
    exec_registry()
        .read()
        .map_err(|_| FfiError::internal("exec registry lock poisoned"))?
        .get(&handle)
        .cloned()
        .ok_or_else(|| FfiError::invalid_handle(handle))
}

fn remove_exec(handle: Handle) -> Result<Option<ExecEntry>, FfiError> {
    Ok(exec_registry()
        .write()
        .map_err(|_| FfiError::internal("exec registry lock poisoned"))?
        .remove(&handle))
}

fn get_exec_control(handle: Handle) -> Result<ExecControl, FfiError> {
    Ok(get_exec(handle)?.control.clone())
}

// ---------------------------------------------------------------------------
// Agent client registry
// ---------------------------------------------------------------------------

type AgentEntry = std::sync::Arc<AgentBridge>;

fn agent_registry() -> &'static RwLock<HashMap<Handle, AgentEntry>> {
    static AGENT_REG: OnceLock<RwLock<HashMap<Handle, AgentEntry>>> = OnceLock::new();
    AGENT_REG.get_or_init(|| RwLock::new(HashMap::new()))
}

fn register_agent(agent: AgentBridge) -> Result<Handle, FfiError> {
    let h = NEXT_AGENT_HANDLE.fetch_add(1, Ordering::Relaxed);
    agent_registry()
        .write()
        .map_err(|_| FfiError::internal("agent registry lock poisoned"))?
        .insert(h, std::sync::Arc::new(agent));
    Ok(h)
}

fn get_agent(handle: Handle) -> Result<AgentEntry, FfiError> {
    agent_registry()
        .read()
        .map_err(|_| FfiError::internal("agent registry lock poisoned"))?
        .get(&handle)
        .cloned()
        .ok_or_else(|| FfiError::invalid_handle(handle))
}

fn remove_agent(handle: Handle) -> Result<Option<AgentEntry>, FfiError> {
    Ok(agent_registry()
        .write()
        .map_err(|_| FfiError::internal("agent registry lock poisoned"))?
        .remove(&handle))
}

// ---------------------------------------------------------------------------
// SSH handle registry
// ---------------------------------------------------------------------------

type SshServerEntry = std::sync::Arc<tokio::sync::Mutex<Option<SshServer>>>;
type SshClientEntry = std::sync::Arc<tokio::sync::Mutex<Option<SshClient>>>;
type SftpClientEntry = std::sync::Arc<tokio::sync::Mutex<Option<SftpClient>>>;

fn ssh_server_registry() -> &'static RwLock<HashMap<Handle, SshServerEntry>> {
    static REG: OnceLock<RwLock<HashMap<Handle, SshServerEntry>>> = OnceLock::new();
    REG.get_or_init(|| RwLock::new(HashMap::new()))
}

fn ssh_client_registry() -> &'static RwLock<HashMap<Handle, SshClientEntry>> {
    static REG: OnceLock<RwLock<HashMap<Handle, SshClientEntry>>> = OnceLock::new();
    REG.get_or_init(|| RwLock::new(HashMap::new()))
}

fn sftp_client_registry() -> &'static RwLock<HashMap<Handle, SftpClientEntry>> {
    static REG: OnceLock<RwLock<HashMap<Handle, SftpClientEntry>>> = OnceLock::new();
    REG.get_or_init(|| RwLock::new(HashMap::new()))
}

fn register_ssh_server(server: SshServer) -> Result<Handle, FfiError> {
    let h = NEXT_SSH_SERVER_HANDLE.fetch_add(1, Ordering::Relaxed);
    ssh_server_registry()
        .write()
        .map_err(|_| FfiError::internal("SSH server registry lock poisoned"))?
        .insert(
            h,
            std::sync::Arc::new(tokio::sync::Mutex::new(Some(server))),
        );
    Ok(h)
}

fn remove_ssh_server(handle: Handle) -> Result<SshServerEntry, FfiError> {
    ssh_server_registry()
        .write()
        .map_err(|_| FfiError::internal("SSH server registry lock poisoned"))?
        .remove(&handle)
        .ok_or_else(|| FfiError::invalid_handle(handle))
}

fn get_ssh_server(handle: Handle) -> Result<SshServerEntry, FfiError> {
    ssh_server_registry()
        .read()
        .map_err(|_| FfiError::internal("SSH server registry lock poisoned"))?
        .get(&handle)
        .cloned()
        .ok_or_else(|| FfiError::invalid_handle(handle))
}

fn register_ssh_client(client: SshClient) -> Result<Handle, FfiError> {
    let h = NEXT_SSH_CLIENT_HANDLE.fetch_add(1, Ordering::Relaxed);
    ssh_client_registry()
        .write()
        .map_err(|_| FfiError::internal("SSH client registry lock poisoned"))?
        .insert(
            h,
            std::sync::Arc::new(tokio::sync::Mutex::new(Some(client))),
        );
    Ok(h)
}

fn get_ssh_client(handle: Handle) -> Result<SshClientEntry, FfiError> {
    ssh_client_registry()
        .read()
        .map_err(|_| FfiError::internal("SSH client registry lock poisoned"))?
        .get(&handle)
        .cloned()
        .ok_or_else(|| FfiError::invalid_handle(handle))
}

fn remove_ssh_client(handle: Handle) -> Result<SshClientEntry, FfiError> {
    ssh_client_registry()
        .write()
        .map_err(|_| FfiError::internal("SSH client registry lock poisoned"))?
        .remove(&handle)
        .ok_or_else(|| FfiError::invalid_handle(handle))
}

fn register_sftp_client(client: SftpClient) -> Result<Handle, FfiError> {
    let h = NEXT_SFTP_HANDLE.fetch_add(1, Ordering::Relaxed);
    sftp_client_registry()
        .write()
        .map_err(|_| FfiError::internal("SFTP client registry lock poisoned"))?
        .insert(
            h,
            std::sync::Arc::new(tokio::sync::Mutex::new(Some(client))),
        );
    Ok(h)
}

fn get_sftp_client(handle: Handle) -> Result<SftpClientEntry, FfiError> {
    sftp_client_registry()
        .read()
        .map_err(|_| FfiError::internal("SFTP client registry lock poisoned"))?
        .get(&handle)
        .cloned()
        .ok_or_else(|| FfiError::invalid_handle(handle))
}

fn remove_sftp_client(handle: Handle) -> Result<SftpClientEntry, FfiError> {
    sftp_client_registry()
        .write()
        .map_err(|_| FfiError::internal("SFTP client registry lock poisoned"))?
        .remove(&handle)
        .ok_or_else(|| FfiError::invalid_handle(handle))
}

// ---------------------------------------------------------------------------
// Cancellation token registry
//
// Go allocates a cancel_id before each blocking call and registers a
// CancellationToken here. When the Go context is cancelled, Go calls
// msb_cancel_trigger(id) which fires the token, causing the in-flight
// Rust async op to abort via tokio::select!. After the goroutine completes
// (whether by cancellation or normal return) Go calls msb_cancel_unregister.
// ---------------------------------------------------------------------------

fn cancel_registry() -> &'static RwLock<HashMap<u64, CancellationToken>> {
    static CANCEL_REG: OnceLock<RwLock<HashMap<u64, CancellationToken>>> = OnceLock::new();
    CANCEL_REG.get_or_init(|| RwLock::new(HashMap::new()))
}

/// Register a new CancellationToken for a call identified by `id`.
fn cancel_register(id: u64) {
    let token = CancellationToken::new();
    if let Ok(mut reg) = cancel_registry().write() {
        reg.insert(id, token);
    }
}

/// Fire the token for `id`. No-op if the id is not registered (already
/// unregistered) or if the lock is poisoned.
fn cancel_trigger(id: u64) {
    if let Ok(reg) = cancel_registry().read()
        && let Some(token) = reg.get(&id)
    {
        token.cancel();
    }
}

/// Remove and drop the token for `id`. No-op if the lock is poisoned.
fn cancel_unregister(id: u64) {
    if let Ok(mut reg) = cancel_registry().write() {
        reg.remove(&id);
    }
}

/// Look up the cancellation token for `id`. Returns an internal error if the
/// token is not registered (caller race with msb_cancel_unregister) or if the
/// lock is poisoned.
fn lookup_cancel_token(id: u64) -> Result<CancellationToken, FfiError> {
    cancel_registry()
        .read()
        .map_err(|_| FfiError::internal("cancel registry lock poisoned"))?
        .get(&id)
        .cloned()
        .ok_or_else(|| FfiError::internal("cancel token not found"))
}

/// Run an async future, aborting if the given CancellationToken is fired.
/// Returns FfiError with kind=internal and message="cancelled" on cancellation.
async fn run_cancellable<F, T>(token: CancellationToken, fut: F) -> Result<T, FfiError>
where
    F: std::future::Future<Output = Result<T, FfiError>>,
{
    tokio::select! {
        result = fut => result,
        _ = token.cancelled() => Err(FfiError::new(error_kind::CANCELLED, "cancelled")),
    }
}

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

/// Stable string tags for error kinds sent across the FFI. The Go side maps
/// these to `microsandbox.ErrorKind`. Keep in sync with Go's `errors.go`.
mod error_kind {
    pub const SANDBOX_NOT_FOUND: &str = "sandbox_not_found";
    pub const SANDBOX_STILL_RUNNING: &str = "sandbox_still_running";
    pub const SANDBOX_NOT_RUNNING: &str = "sandbox_not_running";
    pub const SANDBOX_ALREADY_EXISTS: &str = "sandbox_already_exists";
    pub const SANDBOX_REPLACED: &str = "sandbox_replaced";
    pub const SANDBOX_STOP_TIMED_OUT: &str = "sandbox_stop_timed_out";
    pub const VOLUME_NOT_FOUND: &str = "volume_not_found";
    pub const VOLUME_ALREADY_EXISTS: &str = "volume_already_exists";
    pub const EXEC_TIMEOUT: &str = "exec_timeout";
    pub const STOP_TIMEOUT: &str = "stop_timeout";
    pub const RESIZE_TIMEOUT: &str = "resize_timeout";
    pub const NO_DEFAULT_COMMAND: &str = "no_default_command";
    pub const INVALID_CONFIG: &str = "invalid_config";
    pub const INVALID_ARGUMENT: &str = "invalid_argument";
    pub const INVALID_HANDLE: &str = "invalid_handle";
    pub const BUFFER_TOO_SMALL: &str = "buffer_too_small";
    pub const CANCELLED: &str = "cancelled";
    pub const INTERNAL: &str = "internal";
    pub const FILESYSTEM: &str = "filesystem";
    pub const IMAGE_NOT_FOUND: &str = "image_not_found";
    pub const IMAGE_IN_USE: &str = "image_in_use";
    pub const SNAPSHOT_NOT_FOUND: &str = "snapshot_not_found";
    pub const SNAPSHOT_ALREADY_EXISTS: &str = "snapshot_already_exists";
    pub const SNAPSHOT_SANDBOX_RUNNING: &str = "snapshot_sandbox_running";
    pub const SNAPSHOT_IMAGE_MISSING: &str = "snapshot_image_missing";
    pub const SNAPSHOT_INTEGRITY: &str = "snapshot_integrity";
    pub const SNAPSHOT_MIGRATION: &str = "snapshot_migration";
    pub const SNAPSHOT_SOURCE_RECOVERY: &str = "snapshot_source_recovery";
    pub const SNAPSHOT_IMPORT: &str = "snapshot_import";
    pub const SNAPSHOT_GROUP_REMOVAL_RECOVERY: &str = "snapshot_group_removal_recovery";
    pub const SNAPSHOT_REMOVAL_RECOVERY: &str = "snapshot_removal_recovery";
    pub const SNAPSHOT_VERIFICATION: &str = "snapshot_verification";
    pub const PATCH_FAILED: &str = "patch_failed";
    pub const METRICS_DISABLED: &str = "metrics_disabled";
    pub const METRICS_UNAVAILABLE: &str = "metrics_unavailable";
    pub const UNSUPPORTED_OPERATION: &str = "unsupported_operation";
    pub const CLOUD_ONLY: &str = "cloud_only";
    pub const MODIFICATION_NOT_CONFIRMED: &str = "modification_not_confirmed";
    pub const IO: &str = "io";
    pub const SERVICE_NOT_FOUND: &str = "service_not_found";
    pub const SERVICE_ALREADY_EXISTS: &str = "service_already_exists";
    pub const SERVICE: &str = "service";
}

struct FfiError {
    kind: &'static str,
    message: String,
    changed: Option<microsandbox::ChangeState>,
    recovery: Option<Box<microsandbox::SnapshotSourceRecoveryError>>,
    import: Option<Box<microsandbox::SnapshotImportError>>,
    verification: Option<Box<microsandbox::snapshot::SnapshotGroupVerifyReport>>,
    removal: Option<Box<(microsandbox::CheckpointRemoveResult, String)>>,
    group_removal: Option<Box<(microsandbox::SnapshotRemoveResult, String)>>,
    #[expect(
        clippy::box_collection,
        reason = "a single pointer keeps the common FFI error small; only resize timeouts allocate"
    )]
    resize_status: Option<Box<Vec<microsandbox::sandbox::ResourceResizeStatus>>>,
    resize_wait: Option<Box<microsandbox::ResizeWaitError>>,
    service: Option<Box<service::ServiceErrorDetails>>,
    os_error: Option<i32>,
}

impl std::fmt::Debug for FfiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiError")
            .field("kind", &self.kind)
            .field("message", &self.message)
            .finish_non_exhaustive()
    }
}

#[derive(serde::Deserialize)]
struct BranchManyRequest {
    names: Vec<String>,
    source_identity: Option<String>,
    #[serde(default)]
    guest_flush: microsandbox::snapshot::GuestFlush,
    #[serde(default)]
    volumes: HashMap<String, MountSpec>,
}

// ---------------------------------------------------------------------------
// Helpers: C <-> Rust string/buffer marshaling
// ---------------------------------------------------------------------------

/// SAFETY: `ptr` must either be null or a valid null-terminated C string
/// owned by the caller and live for the duration of this call.
unsafe fn cstr(ptr: *const c_char) -> Result<String, FfiError> {
    if ptr.is_null() {
        return Err(FfiError::invalid_argument("null pointer argument"));
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map(|s| s.to_owned())
        .map_err(|e| FfiError::invalid_argument(format!("invalid UTF-8: {e}")))
}

/// SAFETY: when `len > 0`, `ptr` must point to `len` readable bytes owned by
/// the caller for the duration of this call.
unsafe fn bytes(ptr: *const c_uchar, len: usize) -> Result<Vec<u8>, FfiError> {
    if len == 0 {
        return Ok(Vec::new());
    }
    if ptr.is_null() {
        return Err(FfiError::invalid_argument("null byte pointer argument"));
    }
    Ok(unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec())
}

/// Heap-allocate bytes for Go. The caller owns the result and must release it
/// with `msb_agent_free_bytes(ptr, len)`.
fn write_agent_bytes(
    data: Vec<u8>,
    out_ptr: *mut *mut c_uchar,
    out_len: *mut usize,
) -> Result<(), FfiError> {
    if out_ptr.is_null() || out_len.is_null() {
        return Err(FfiError::invalid_argument("null output pointer argument"));
    }
    if data.is_empty() {
        unsafe {
            *out_ptr = std::ptr::null_mut();
            *out_len = 0;
        }
        return Ok(());
    }
    let len = data.len();
    let mut boxed = data.into_boxed_slice();
    let ptr = boxed.as_mut_ptr();
    std::mem::forget(boxed);
    unsafe {
        *out_ptr = ptr;
        *out_len = len;
    }
    Ok(())
}

/// Copy `json` (plus a trailing NUL) into the caller-provided buffer.
/// Returns an `FfiError` if the buffer is too small so the caller can grow.
fn write_output(buf: *mut c_uchar, buf_len: usize, json: &str) -> Result<(), FfiError> {
    check_output_capacity(buf_len, json)?;
    let bytes = json.as_bytes();
    // SAFETY: caller promises `buf` points to `buf_len` writable bytes.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, bytes.len());
        *buf.add(bytes.len()) = 0;
    }
    Ok(())
}

fn check_output_capacity(buf_len: usize, json: &str) -> Result<(), FfiError> {
    let needed = json.len() + 1;
    if needed > buf_len {
        return Err(FfiError::new(
            error_kind::BUFFER_TOO_SMALL,
            format!("output buffer too small: need {needed}, have {buf_len}"),
        ));
    }
    Ok(())
}

/// Heap-allocate an error as a null-terminated C string. Ownership transfers
/// to the Go caller, which MUST free via `msb_free_string`.
///
/// NUL bytes in the serialized JSON (which can only originate from the error
/// message, since `kind` is always an ASCII tag) are stripped before building
/// the CString so the conversion is infallible and never loses context.
fn err_ptr(err: FfiError) -> *mut c_char {
    let mut json = err.to_json().into_bytes();
    json.retain(|b| *b != 0);
    // SAFETY: NULs have been stripped, so `CString::new` cannot fail.
    CString::new(json)
        .expect("NULs were stripped; CString::new cannot fail")
        .into_raw()
}

/// Run a fallible closure, writing its successful JSON to `buf` or returning
/// an error C string. Consolidates the success/error branching.
fn run(
    buf: *mut c_uchar,
    buf_len: usize,
    f: impl FnOnce() -> Result<String, FfiError>,
) -> *mut c_char {
    match f().and_then(|json| write_output(buf, buf_len, &json)) {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

/// Like `run`, but wraps the async work in a CancellationToken looked up by
/// `cancel_id`. The closure returns a boxed future; this helper looks up the
/// token, drives the future with `block_on(run_cancellable(...))`, and writes
/// the result.
///
/// If the token is triggered before the future completes, the call returns a
/// `cancelled` error immediately. The Tokio task is dropped (aborted) at the
/// select! boundary — side effects that completed before cancellation may have
/// already landed, but no further work is done.
///
/// `run_c` is the single owner of `cancel_unregister` for the blocking-call
/// path: it always unregisters on return, regardless of success or error, so
/// call sites must not unregister themselves.
fn run_c(
    cancel_id: u64,
    buf: *mut c_uchar,
    buf_len: usize,
    f: impl FnOnce() -> Result<
        std::pin::Pin<Box<dyn std::future::Future<Output = Result<String, FfiError>> + Send>>,
        FfiError,
    >,
) -> *mut c_char {
    let result = (|| -> Result<(), FfiError> {
        let token = lookup_cancel_token(cancel_id)?;
        let fut = f()?;
        // Windows CGO threads can have only a 1 MiB native stack. Polling nested, unoptimized Rust
        // creation futures there can overflow before validation returns. Use the existing
        // Rust worker pool; only owned operation state crosses this boundary, and the FFI
        // call still waits before writing its caller-owned output buffer. Cancellation stays
        // inside the worker future, so returning a cancelled result also drops that work.
        #[cfg(windows)]
        let json = rt()
            .block_on(rt().spawn(run_cancellable(token, fut)))
            .map_err(|error| {
                FfiError::internal(format!("native operation task failed: {error}"))
            })??;
        #[cfg(not(windows))]
        let json = rt().block_on(run_cancellable(token, fut))?;
        write_output(buf, buf_len, &json)
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

// ---------------------------------------------------------------------------
// msb_free_string
// ---------------------------------------------------------------------------

/// Free a C string previously returned as an error from any `msb_*` function.
/// Safe to call with a null pointer (no-op).
///
/// # Safety
/// `ptr` must be either null or a pointer returned by this library's
/// `CString::into_raw` — callers from Go produce this via error returns only.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        // SAFETY: We only ever return pointers built via `CString::into_raw`.
        unsafe { drop(CString::from_raw(ptr)) };
    }
}

// ---------------------------------------------------------------------------
// msb_set_sdk_msb_path
// ---------------------------------------------------------------------------

/// Push the SDK-resolved msb binary path into the Rust resolver's tier 2.
/// An explicit process-level override; automatic home discovery does not set it.
/// Set-once: subsequent calls are ignored (matches the OnceLock in
/// microsandbox::config). Null or invalid-UTF-8 paths are silently ignored
/// since the resolver's lower tiers (~/.microsandbox/bin/msb, PATH) still
/// work as fallbacks.
///
/// # Safety
/// `path` must be either null or a valid null-terminated UTF-8 C string
/// owned by the caller for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_set_sdk_msb_path(path: *const c_char) {
    if path.is_null() {
        return;
    }
    if let Ok(s) = unsafe { CStr::from_ptr(path) }.to_str() {
        microsandbox::config::set_sdk_msb_path(s);
    }
}

// ---------------------------------------------------------------------------
// Cancellation entry points
//
// Usage from Go (in call()):
//   1. Before spawning the CGO goroutine: id = msb_cancel_alloc()
//   2. If ctx.Done() fires:              msb_cancel_trigger(id)
//   3. After the goroutine returns:      msb_cancel_unregister(id)
//
// Every blocking msb_* function accepts a cancel_id as its first argument
// and passes the token into run_c / run_cancellable.
// ---------------------------------------------------------------------------

/// Allocate and register a new CancellationToken. Returns the opaque id that
/// must be passed to the corresponding blocking msb_* call and later freed
/// with msb_cancel_unregister.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_cancel_alloc() -> u64 {
    let id = NEXT_CANCEL_ID.fetch_add(1, Ordering::Relaxed);
    cancel_register(id);
    id
}

/// Trigger cancellation for the given id. Safe to call multiple times or
/// after msb_cancel_unregister (no-op in those cases).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_cancel_trigger(id: u64) {
    cancel_trigger(id);
}

/// Remove the token for `id`. Called by Go after the blocking goroutine
/// returns, regardless of whether cancellation was triggered.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_cancel_unregister(id: u64) {
    cancel_unregister(id);
}

// ---------------------------------------------------------------------------
// Sandbox — create
//
// Input:
//   name: null-terminated C string, owned by caller (Go), borrowed for call.
//   opts_json: JSON object with optional fields (image, memory_mib, cpus,
//     max_memory_mib, max_cpus, thp, workdir, env). Owned by caller, borrowed for call.
// Output on success: {"handle": <u64>, "id": <string>, "backend_kind": <string>}
// The caller MUST eventually call `msb_sandbox_close(handle)` to release.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Sandbox create — deserialized option types
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize, Default)]
struct NetworkPolicyRule {
    action: String,
    #[serde(default = "default_egress")]
    direction: String,
    destination: Option<String>,
    /// Single protocol shorthand. Mutually compatible with `protocols`;
    /// when both are set the union is used.
    protocol: Option<String>,
    /// Multi-protocol list. Empty matches any protocol.
    #[serde(default)]
    protocols: Vec<String>,
    /// Single port or range as a string ("443" or "8000-9000").
    /// Numeric is also accepted for backward compatibility.
    port: Option<serde_json::Value>,
    /// Multi-port list. Each entry may be a single port or a range.
    #[serde(default)]
    ports: Vec<serde_json::Value>,
}

fn default_egress() -> String {
    "egress".into()
}

fn default_host_bind() -> String {
    "127.0.0.1".into()
}

fn default_port_protocol() -> String {
    "tcp".into()
}

fn default_vsock_socket_type() -> String {
    "stream".into()
}

/// Custom policy. Parity-aligned with Node/Python: `default_egress` and
/// `default_ingress` are the asymmetric default actions. Empty defaults to
/// deny egress / allow ingress (matching the default public profile).
#[derive(serde::Deserialize, Default)]
struct CustomNetworkPolicy {
    default_egress: Option<String>,
    default_ingress: Option<String>,
    #[serde(default)]
    rules: Vec<NetworkPolicyRule>,
}

#[derive(serde::Deserialize, Default)]
struct TlsOpts {
    #[serde(default)]
    bypass: Vec<String>,
    verify_upstream: Option<bool>,
    intercepted_ports: Option<Vec<u16>>,
    block_quic: Option<bool>,
    ca_cert: Option<String>,
    ca_key: Option<String>,
    /// Extra CA certificates to trust for upstream verification.
    #[serde(default)]
    upstream_ca_certs: Vec<String>,
    /// Host-scoped CA certificates to trust for upstream verification.
    #[serde(default)]
    scoped_upstream_ca_certs: Vec<ScopedUpstreamCaCertOpts>,
    /// Host-scoped upstream certificate verification overrides.
    #[serde(default)]
    scoped_verify_upstream: Vec<ScopedVerifyUpstreamOpts>,
}

#[derive(Clone, serde::Deserialize, Default)]
struct ScopedUpstreamCaCertOpts {
    pattern: String,
    path: String,
}

#[derive(Clone, serde::Deserialize, Default)]
struct ScopedVerifyUpstreamOpts {
    pattern: String,
    verify: bool,
}

#[derive(serde::Deserialize, Default)]
struct DnsOpts {
    rebind_protection: Option<bool>,
    #[serde(default)]
    nameservers: Vec<String>,
    query_timeout_ms: Option<u64>,
}

/// Rate limiter for one traffic direction. A missing bucket leaves that
/// dimension unlimited.
#[derive(Clone, serde::Deserialize)]
struct RateLimiterOpts {
    bandwidth: Option<TokenBucketOpts>,
    ops: Option<TokenBucketOpts>,
}

/// Egress and ingress rate limiters for the local network.
#[derive(Clone, serde::Deserialize)]
struct NetworkRateLimiterOpts {
    egress: Option<RateLimiterOpts>,
    ingress: Option<RateLimiterOpts>,
}

/// Token bucket: `size` tokens (bytes or frames) refilled every
/// `refill_time_ms`, plus an optional startup-only burst.
#[derive(Clone, serde::Deserialize)]
struct TokenBucketOpts {
    size: u64,
    refill_time_ms: u64,
    #[serde(default)]
    one_time_burst: u64,
}

#[derive(serde::Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct InterfaceOverridesOpts {
    mac: Option<String>,
    mtu: Option<u16>,
    ipv4_address: Option<String>,
    ipv6_address: Option<String>,
    ipv4_pool: Option<String>,
    ipv6_pool: Option<String>,
}

#[derive(serde::Deserialize, Default)]
struct NetworkOpts {
    /// Removed preset field retained only to return migration guidance instead
    /// of silently accepting JSON from an older Go SDK.
    #[serde(rename = "policy")]
    removed_policy: Option<String>,
    custom_policy: Option<CustomNetworkPolicy>,
    /// DNS configuration. Replaces the legacy flat `dns_rebind_protection`.
    dns: Option<DnsOpts>,
    /// Legacy alias kept for back-compat with older Go callers; merged into
    /// `dns.rebind_protection` if both are set, with `dns` winning.
    dns_rebind_protection: Option<bool>,
    /// Convenience: deny these exact domains (DNS-level).
    #[serde(default)]
    deny_domains: Vec<String>,
    /// Convenience: deny these domain suffixes (DNS-level).
    #[serde(default)]
    deny_domain_suffixes: Vec<String>,
    tls: Option<TlsOpts>,
    strict: Option<bool>,
    /// Ports nested inside network: {host_port: guest_port}.
    #[serde(default)]
    ports: HashMap<u16, u16>,
    /// Ports nested inside network with explicit bind addresses.
    #[serde(default)]
    port_bindings: Vec<PortBindingOpts>,
    /// Accept-queue depth for published TCP port listeners.
    tcp_accept_queue_size: Option<u32>,
    max_inbound_tcp_connections: Option<usize>,
    /// IPv4 pool used to derive per-sandbox /30 guest subnets.
    ipv4_pool: Option<String>,
    /// IPv6 pool used to derive per-sandbox /64 guest prefixes.
    ipv6_pool: Option<String>,
    /// Guest interface overrides, including nested pool overrides.
    interface: Option<InterfaceOverridesOpts>,
    /// NAT64 /96 prefixes for policy classification.
    #[serde(default)]
    nat64_prefixes: Vec<String>,
    #[serde(alias = "max_connections")]
    max_tcp_connections: Option<usize>,
    max_udp_connections: Option<usize>,
    /// Local egress and ingress rate limiters.
    rate_limiter: Option<NetworkRateLimiterOpts>,
    /// Sandbox-wide secret violation action: "block", "block-and-log",
    /// "block-and-terminate".
    secret_violation_action: Option<String>,
    /// Trust the host's extra CA certificates inside the guest.
    trust_host_cas: Option<bool>,
    /// HTTP denial response settings.
    http: Option<microsandbox_network::config::HttpConfig>,
}

#[derive(Clone, serde::Deserialize)]
struct OutboundProxyOpts {
    protocol: String,
    address: String,
    #[serde(default)]
    user_id: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password_source: Option<SecretSourceOpts>,
}

#[derive(Clone, serde::Deserialize)]
struct SecretSourceOpts {
    kind: String,
    #[serde(default)]
    var: Option<String>,
    #[serde(default)]
    reference: Option<String>,
}

#[derive(serde::Deserialize)]
struct SecretOpts {
    env_var: String,
    value: String,
    #[serde(default)]
    allow: Vec<String>,
    #[serde(default)]
    passthrough: Vec<String>,
    placeholder: Option<String>,
    require_tls_identity: Option<bool>,
    #[serde(default)]
    substitution: SecretSubstitutionOpts,
    violation_action: Option<String>,
}

#[derive(serde::Deserialize, Default)]
struct SecretSubstitutionOpts {
    headers: Option<bool>,
    #[serde(default)]
    header_fields: Vec<String>,
    #[serde(default)]
    query: bool,
    #[serde(default)]
    body: bool,
}

#[derive(serde::Deserialize)]
struct PatchOpts {
    kind: String,
    // text / append / mkdir / remove / symlink / copy_file / copy_dir
    path: Option<String>,
    content: Option<String>,
    mode: Option<u32>,
    #[serde(default)]
    replace: bool,
    src: Option<String>,
    dst: Option<String>,
    target: Option<String>,
    link: Option<String>,
}

#[derive(serde::Deserialize, Default)]
struct InitOpts {
    cmd: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    env: Vec<(String, String)>,
}

#[derive(serde::Deserialize, Default)]
struct RegistryAuthOpts {
    username: String,
    password: String,
}

#[derive(serde::Deserialize)]
struct RootDiskOpts {
    /// "managed" | "tmpfs" | "disk-image" | "flat".
    kind: String,
    /// Size in MiB for the managed and tmpfs kinds.
    size_mib: Option<u32>,
    /// Host path of a disk-image root disk.
    path: Option<String>,
    /// Disk image format ("raw" | "qcow2"); derived from the path
    /// extension when absent. vmdk is not supported as a root disk.
    format: Option<String>,
    /// Inner filesystem type of a disk-image root disk (default ext4).
    fstype: Option<String>,
    /// Private flat-root clone strategy ("auto" | "copy" | "reflink").
    clone: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxCreateOpts {
    context_handle: Option<u64>,
    creation_progress: Option<u64>,
    image: Option<String>,
    image_fstype: Option<String>,
    /// Host directory used directly as the root filesystem (bind rootfs).
    /// Mutually exclusive with `image` and `snapshot`.
    image_bind: Option<String>,
    /// Structured root disk config for an OCI rootfs.
    root_disk: Option<RootDiskOpts>,
    /// Deprecated flat spelling of a managed root disk size. Still
    /// accepted so older Go SDK versions keep working against this dylib.
    oci_upper_size_mib: Option<u32>,
    memory_mib: Option<u32>,
    cpus: Option<u8>,
    max_memory_mib: Option<u32>,
    max_cpus: Option<u8>,
    cpu_placement: Option<String>,
    placement_profile: Option<String>,
    thp: Option<String>,
    nested_virt: Option<bool>,
    workdir: Option<String>,
    shell: Option<String>,
    env: Option<HashMap<String, String>>,
    #[serde(default)]
    detached: bool,
    #[serde(default)]
    ephemeral: bool,
    hostname: Option<String>,
    user: Option<String>,
    security_profile: Option<String>,
    deployment_profile: Option<String>,
    #[serde(default)]
    replace: bool,
    /// Timeout in milliseconds between SIGTERM and SIGKILL when
    /// replacing an existing sandbox. `Some(0)` skips SIGTERM. `None`
    /// uses the Rust SDK default when `replace` is set.
    replace_with_timeout_ms: Option<u64>,
    #[serde(default)]
    labels: HashMap<String, String>,
    /// User-workload entrypoint override (separate from `init`, which is
    /// guest PID 1). Sent across as an array of strings.
    entrypoint: Option<Vec<String>>,
    /// User-workload CMD override. `Some([])` explicitly clears image CMD.
    cmd: Option<Vec<String>>,
    /// PID-1 init handoff. Either a bare cmd string or {cmd, args, env}.
    init: Option<InitOpts>,
    /// Sandbox log level: trace/debug/info/warn/error.
    log_level: Option<String>,
    record_events: Option<Vec<microsandbox::logs::EventRecordingSelector>>,

    #[serde(default)]
    quiet_logs: bool,
    /// Named scripts that can be invoked via the agent.
    #[serde(default)]
    scripts: HashMap<String, String>,
    /// Image pull policy: "always", "if-missing", "never".
    pull_policy: Option<String>,
    /// Maximum sandbox lifetime in seconds (0 = unlimited).
    max_duration_secs: Option<u64>,
    /// Idle timeout in seconds (0 = unlimited).
    idle_timeout_secs: Option<u64>,
    /// Per-sandbox metrics sampling interval in milliseconds; zero disables.
    metrics_sample_interval_ms: Option<u64>,
    /// Force-disable per-sandbox metrics sampling.
    disable_metrics_sample: Option<bool>,
    /// Sandbox-wide resource limits applied during agentd PID 1 startup.
    #[serde(default)]
    rlimits: Vec<crate::rlimit::GoRlimit>,
    /// Registry credentials for pulling private images.
    registry_auth: Option<RegistryAuthOpts>,
    /// Pull without credentials, skipping the OS keyring, the registry config
    /// and Docker's credential store. A top-level field, so libraries that
    /// predate it reject the request instead of pulling with ambient auth.
    #[serde(default)]
    registry_anonymous: bool,
    /// Pull the image over plain HTTP instead of HTTPS (registry override).
    #[serde(default)]
    registry_insecure: bool,
    /// PEM-encoded CA root certificates to trust when pulling.
    #[serde(default)]
    registry_ca_certs: Vec<String>,
    network: Option<NetworkOpts>,
    /// Hosts that may receive unchanged placeholders by default.
    #[serde(default)]
    allow_secret_placeholders_for: Vec<String>,
    /// Proxy that all outbound sandbox connections are dialed through.
    proxy: Option<OutboundProxyOpts>,
    /// Top-level ports shorthand: {host_port: guest_port} (TCP).
    #[serde(default)]
    ports: HashMap<u16, u16>,
    /// Top-level UDP ports shorthand: {host_port: guest_port}.
    #[serde(default)]
    ports_udp: HashMap<u16, u16>,
    /// Top-level port bindings with explicit bind addresses.
    #[serde(default)]
    port_bindings: Vec<PortBindingOpts>,
    /// Guest-to-host virtio-vsock routes backed by host Unix sockets.
    #[serde(default)]
    vsock: Vec<VsockRouteOpts>,
    #[serde(default)]
    secrets: Vec<SecretOpts>,
    #[serde(default)]
    patches: Vec<PatchOpts>,
    /// Volume mounts: guest_path → MountSpec.
    #[serde(default)]
    volumes: HashMap<String, MountSpec>,
}

#[derive(serde::Deserialize, Default)]
struct SandboxListOpts {
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    labels: HashMap<String, String>,
}

#[derive(serde::Deserialize, Clone)]
struct PortBindingOpts {
    #[serde(default = "default_host_bind")]
    bind: String,
    host_port: u16,
    guest_port: u16,
    #[serde(default = "default_port_protocol")]
    protocol: String,
}

#[derive(serde::Deserialize)]
struct VsockRouteOpts {
    host_socket: String,
    port: u32,
    #[serde(default = "default_vsock_socket_type")]
    socket_type: String,
}

#[derive(serde::Deserialize, Default)]
struct LogReadOpts {
    tail: Option<usize>,
    since_ms: Option<i64>,
    until_ms: Option<i64>,
    #[serde(default)]
    sources: Vec<String>,
}

#[derive(serde::Deserialize, Default)]
struct LogStreamOpts {
    #[serde(default)]
    sources: Vec<String>,
    since_ms: Option<i64>,
    from_cursor: Option<String>,
    until_ms: Option<i64>,
    #[serde(default)]
    follow: bool,
}

impl LogStreamOpts {
    fn until(&self) -> Result<Option<chrono::DateTime<chrono::Utc>>, FfiError> {
        self.until_ms
            .map(|ms| {
                chrono::DateTime::from_timestamp_millis(ms).ok_or_else(|| {
                    FfiError::invalid_argument(format!("invalid until_ms timestamp: {ms}"))
                })
            })
            .transpose()
    }

    fn log_sources(&self) -> Result<Vec<microsandbox::logs::LogSource>, FfiError> {
        self.sources
            .iter()
            .map(|source| parse_log_source(source))
            .collect()
    }
}

#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct EventStreamOpts {
    categories: Vec<microsandbox::logs::EventCategory>,
    since_ms: Option<i64>,
    until_ms: Option<i64>,
    from_cursor: Option<String>,
    follow: bool,
}

#[derive(serde::Deserialize, Default)]
struct SnapshotCreateOpts {
    name: Option<String>,
    group: Option<String>,
    dest_dir: Option<String>,
    #[serde(default)]
    labels: HashMap<String, String>,
    #[serde(default)]
    force: bool,
    #[serde(default)]
    record_integrity: bool,
    #[serde(default)]
    full: bool,
    #[serde(default)]
    guest_flush: microsandbox::snapshot::GuestFlush,
}

#[derive(serde::Deserialize, Default)]
struct SnapshotSaveOptsJson {
    #[serde(default)]
    compatibility: microsandbox::ArchiveCompatibility,
    since: Option<String>,
    last_layers: Option<usize>,
    #[serde(default)]
    with_parents: bool,
    #[serde(default)]
    with_image: bool,
    #[serde(default)]
    plain_tar: bool,
}

#[derive(serde::Deserialize, Default)]
struct SnapshotLoadOptsJson {
    caller_directory: Option<PathBuf>,
    dest: Option<PathBuf>,
    base: Option<String>,
    group: Option<String>,
    #[serde(default)]
    set_head: bool,
    #[serde(default)]
    maximum_disk_bytes: Option<u64>,
}

#[derive(serde::Deserialize)]
struct SnapshotCopyOpts {
    #[serde(default)]
    labels: HashMap<String, String>,
    #[serde(default)]
    record_integrity: bool,
}

#[derive(serde::Deserialize, Default)]
struct MountSpec {
    bind: Option<String>,
    named: Option<String>,
    /// Exclusive sandbox-owned storage selector; no legacy source is emitted.
    owned: Option<String>,
    named_mode: Option<String>,
    named_kind: Option<String>,
    #[serde(default)]
    tmpfs: bool,
    /// Mount a host disk image (.img/.qcow2/etc.).
    disk: Option<String>,
    /// Disk image format hint ("raw", "qcow2") for `disk` mounts.
    format: Option<String>,
    /// Filesystem hint ("ext4", "xfs") for `disk` mounts.
    fstype: Option<String>,
    #[serde(default)]
    readonly: bool,
    #[serde(default)]
    noexec: bool,
    #[serde(default)]
    nosuid: bool,
    #[serde(default)]
    nodev: bool,
    size_mib: Option<u32>,
    quota_mib: Option<u32>,
    /// Per-mount stat-virtualization policy ("strict" | "relaxed" | "off").
    /// Only valid for bind / named mounts.
    stat_virtualization: Option<String>,
    /// Per-mount host-permission policy ("private" | "mirror").
    /// Only valid for bind / named mounts.
    host_permissions: Option<String>,
    /// Guest uid presented for host files with no per-file stat override.
    /// Must be set together with `override_gid`. Only valid for bind / named mounts.
    override_uid: Option<u32>,
    /// Guest gid presented for host files with no per-file stat override.
    /// Must be set together with `override_uid`. Only valid for bind / named mounts.
    override_gid: Option<u32>,
}

#[derive(Clone, Copy)]
enum FfiNamedMode {
    Existing,
    Create,
    EnsureExists,
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

/// The explicit registry auth a create request asks for, if any. Without it
/// the SDK resolves ambient credentials (keyring, config, Docker).
fn requested_registry_auth(
    auth: Option<RegistryAuthOpts>,
    anonymous: bool,
) -> Result<Option<RegistryAuth>, FfiError> {
    match (auth, anonymous) {
        (Some(_), true) => Err(FfiError::invalid_argument(
            "registry_anonymous and registry_auth are mutually exclusive",
        )),
        (Some(auth), false) => Ok(Some(RegistryAuth::Basic {
            username: auth.username,
            password: auth.password,
        })),
        (None, true) => Ok(Some(RegistryAuth::Anonymous)),
        (None, false) => Ok(None),
    }
}

/// Parse the shared policy vocabulary without applying DNS, TLS, or bootstrap options.
fn parse_custom_network_policy(
    cp: &CustomNetworkPolicy,
    mut rules: Vec<microsandbox_network::policy::Rule>,
) -> Result<microsandbox_network::policy::NetworkPolicy, FfiError> {
    use microsandbox_network::policy::{Action, Direction, NetworkPolicy, Rule};

    let default_egress = match cp.default_egress.as_deref() {
        Some(s) => parse_action(s)?,
        None => Action::Deny,
    };
    let default_ingress = match cp.default_ingress.as_deref() {
        Some(s) => parse_action(s)?,
        None => Action::Allow,
    };
    for r in &cp.rules {
        let action = parse_action(&r.action)?;
        let direction = match r.direction.as_str() {
            "egress" | "outbound" => Direction::Egress,
            "ingress" | "inbound" => Direction::Ingress,
            "any" | "both" => Direction::Any,
            other => {
                return Err(FfiError::invalid_argument(format!(
                    "unknown direction: {other}"
                )));
            }
        };
        rules.push(Rule {
            action,
            direction,
            destination: parse_destination(r.destination.as_deref())?,
            protocols: parse_protocols(r.protocol.as_deref(), &r.protocols)?,
            ports: parse_ports(r.port.as_ref(), &r.ports)?,
        });
    }
    Ok(NetworkPolicy {
        default_egress,
        default_ingress,
        rules,
    })
}

/// Convert the FFI proxy credentials into the durable Rust credentials.
///
/// Rejects credentials on protocols that do not accept them, a partial
/// username/password-source pair, and a password source the runtime cannot
/// resolve.
fn proxy_credentials(
    proxy: &OutboundProxyOpts,
) -> Result<Option<(String, microsandbox::sandbox::SecretSource)>, FfiError> {
    let credentials_supported = proxy.protocol == "socks5" || proxy.protocol == "http_connect";
    if !credentials_supported && (proxy.username.is_some() || proxy.password_source.is_some()) {
        return Err(FfiError::invalid_argument(
            "credentials are only supported for SOCKS5 and HTTP CONNECT proxies",
        ));
    }

    let Some(username) = &proxy.username else {
        if proxy.password_source.is_some() {
            return Err(FfiError::invalid_argument(
                "proxy username and password source must be provided together",
            ));
        }
        return Ok(None);
    };
    let Some(source) = &proxy.password_source else {
        return Err(FfiError::invalid_argument(
            "proxy username and password source must be provided together",
        ));
    };
    let password = match source.kind.as_str() {
        "env" => {
            let Some(var) = source.var.as_deref().filter(|var| !var.is_empty()) else {
                return Err(FfiError::invalid_argument(
                    "proxy password source requires a non-empty host environment variable name",
                ));
            };
            microsandbox::sandbox::SecretSource::env(var)
        }
        "store" => {
            let Some(reference) = source
                .reference
                .as_deref()
                .filter(|reference| !reference.is_empty())
            else {
                return Err(FfiError::invalid_argument(
                    "proxy password source requires a non-empty host secret store reference",
                ));
            };
            microsandbox::sandbox::SecretSource::store(reference)
        }
        kind => {
            return Err(FfiError::invalid_argument(format!(
                "unsupported proxy password source {kind:?}; expected env or store"
            )));
        }
    };

    Ok(Some((username.clone(), password)))
}

/// Apply the single outbound proxy carried by the create payload.
fn apply_outbound_proxy(
    builder: microsandbox::sandbox::SandboxBuilder,
    proxy: OutboundProxyOpts,
) -> Result<microsandbox::sandbox::SandboxBuilder, FfiError> {
    let credentials = proxy_credentials(&proxy)?;

    Ok(match proxy.protocol.as_str() {
        "http_connect" => builder.proxy(move |p| {
            let proxy_builder = p.http_connect(proxy.address);
            match credentials {
                Some((username, password)) => proxy_builder.credentials(username, password),
                None => proxy_builder,
            }
        }),
        "socks4" => builder.proxy(move |p| {
            let proxy_builder = p.socks4(proxy.address);
            match proxy.user_id {
                Some(user_id) => proxy_builder.user_id(user_id),
                None => proxy_builder,
            }
        }),
        "socks5" => builder.proxy(move |p| {
            let proxy_builder = p.socks5(proxy.address);
            match credentials {
                Some((username, password)) => proxy_builder.credentials(username, password),
                None => proxy_builder,
            }
        }),
        protocol => {
            return Err(FfiError::invalid_argument(format!(
                "unsupported outbound proxy protocol {protocol:?}"
            )));
        }
    })
}

fn parse_interface_mac(raw: &str) -> Result<[u8; 6], FfiError> {
    if raw.contains('.') {
        return Err(FfiError::invalid_argument(format!(
            "network.interface.mac {raw:?} must use ':' or '-' between hex octets"
        )));
    }
    let bytes = raw.as_bytes();
    if bytes.len() != 17 {
        return Err(FfiError::invalid_argument(format!(
            "network.interface.mac {raw:?} must have six colon- or hyphen-separated hex octets"
        )));
    }
    let separator = bytes[2];
    if !matches!(separator, b':' | b'-') {
        return Err(FfiError::invalid_argument(format!(
            "network.interface.mac {raw:?} must use ':' or '-' between hex octets"
        )));
    }

    let mut octets = [0u8; 6];
    for (index, octet) in octets.iter_mut().enumerate() {
        let start = index * 3;
        if index > 0 && bytes[start - 1] != separator {
            return Err(FfiError::invalid_argument(format!(
                "network.interface.mac {raw:?} must use one consistent separator"
            )));
        }
        let high = hex_nibble(bytes[start]).ok_or_else(|| {
            FfiError::invalid_argument(format!(
                "network.interface.mac {raw:?} contains a non-hex octet"
            ))
        })?;
        let low = hex_nibble(bytes[start + 1]).ok_or_else(|| {
            FfiError::invalid_argument(format!(
                "network.interface.mac {raw:?} contains a non-hex octet"
            ))
        })?;
        *octet = (high << 4) | low;
    }

    Ok(octets)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn interface_identity_overrides(
    interface: &InterfaceOverridesOpts,
) -> Result<microsandbox_network::config::InterfaceOverrides, FfiError> {
    let mac = interface
        .mac
        .as_deref()
        .map(parse_interface_mac)
        .transpose()?;

    if interface.mtu.is_some_and(|mtu| mtu < 68) {
        return Err(FfiError::invalid_argument(
            "network.interface.mtu must be between 68 and 65535",
        ));
    }
    let mtu = interface.mtu;

    let ipv4_address = interface
        .ipv4_address
        .as_deref()
        .map(|raw| {
            raw.parse::<Ipv4Addr>().map_err(|e| {
                FfiError::invalid_argument(format!("network.interface.ipv4_address {raw:?}: {e}"))
            })
        })
        .transpose()?;

    let ipv6_address = interface
        .ipv6_address
        .as_deref()
        .map(|raw| {
            let addr = raw.parse::<Ipv6Addr>().map_err(|e| {
                FfiError::invalid_argument(format!("network.interface.ipv6_address {raw:?}: {e}"))
            })?;
            if addr.to_ipv4_mapped().is_some() {
                return Err(FfiError::invalid_argument(format!(
                    "network.interface.ipv6_address {raw:?} must not be IPv4-mapped"
                )));
            }
            Ok(addr)
        })
        .transpose()?;

    Ok(microsandbox_network::config::InterfaceOverrides {
        mac,
        mtu,
        ipv4_address,
        ipv6_address,
        ipv4_pool: None,
        ipv6_pool: None,
    })
}

fn effective_pools(net: &NetworkOpts) -> Result<(Option<String>, Option<String>), FfiError> {
    let nested = net.interface.as_ref();
    if net.ipv4_pool.is_some() && nested.is_some_and(|i| i.ipv4_pool.is_some()) {
        return Err(FfiError::invalid_argument(
            "network.ipv4_pool and network.interface.ipv4_pool are mutually exclusive",
        ));
    }
    if net.ipv6_pool.is_some() && nested.is_some_and(|i| i.ipv6_pool.is_some()) {
        return Err(FfiError::invalid_argument(
            "network.ipv6_pool and network.interface.ipv6_pool are mutually exclusive",
        ));
    }

    let ipv4_pool = nested
        .and_then(|i| i.ipv4_pool.clone())
        .or_else(|| net.ipv4_pool.clone());
    let ipv6_pool = nested
        .and_then(|i| i.ipv6_pool.clone())
        .or_else(|| net.ipv6_pool.clone());

    Ok((ipv4_pool, ipv6_pool))
}

fn apply_network(
    mut builder: microsandbox::sandbox::SandboxBuilder,
    net: &NetworkOpts,
) -> Result<microsandbox::sandbox::SandboxBuilder, FfiError> {
    use microsandbox_network::policy::{Action, Destination, NetworkPolicy, Rule};

    // Bulk DNS-level deny rules (composed up-front so any error short-
    // circuits before we touch the builder).
    let mut bulk_deny: Vec<Rule> = Vec::new();
    for d in &net.deny_domains {
        let domain = d
            .parse()
            .map_err(|e| FfiError::invalid_argument(format!("deny_domains[{d:?}]: {e}")))?;
        bulk_deny.push(Rule::deny_egress(Destination::Domain(domain)));
    }
    for s in &net.deny_domain_suffixes {
        let suffix = s
            .parse()
            .map_err(|e| FfiError::invalid_argument(format!("deny_domain_suffixes[{s:?}]: {e}")))?;
        bulk_deny.push(Rule::deny_egress(Destination::DomainSuffix(suffix)));
    }

    let mut policy_set = false;

    if net.removed_policy.is_some() {
        return Err(FfiError::invalid_argument(
            "string network policy presets were removed; use NetworkPolicy.FromProfiles, NetworkPolicy.None, or NetworkPolicy.AllowAll",
        ));
    }

    // Custom policy.
    if let Some(ref cp) = net.custom_policy {
        let policy = parse_custom_network_policy(cp, bulk_deny.clone())?;
        builder = builder.network(|n| n.policy(policy));
        policy_set = true;
    }

    // No custom policy was specified, but legacy DNS deny entries
    // were. Use permissive defaults so the rest of the network keeps
    // working — preserves the legacy "full network minus blocked domains"
    // semantics.
    if !policy_set && !bulk_deny.is_empty() {
        let policy = NetworkPolicy {
            default_egress: Action::Allow,
            default_ingress: Action::Allow,
            rules: bulk_deny,
        };
        builder = builder.network(|n| n.policy(policy));
    }

    let identity = net
        .interface
        .as_ref()
        .map(interface_identity_overrides)
        .transpose()?;
    if let Some(overrides) = identity.filter(|o| {
        o.mac.is_some() || o.mtu.is_some() || o.ipv4_address.is_some() || o.ipv6_address.is_some()
    }) {
        builder = builder.network(|n| n.interface(overrides));
    }

    let (ipv4_pool, ipv6_pool) = effective_pools(net)?;
    if let Some(raw) = ipv4_pool {
        let pool: ipnetwork::Ipv4Network = raw
            .parse()
            .map_err(|e| FfiError::invalid_argument(format!("ipv4_pool {raw:?}: {e}")))?;
        builder = builder.network(|n| n.ipv4_pool(pool));
    }
    if let Some(raw) = ipv6_pool {
        let pool: ipnetwork::Ipv6Network = raw
            .parse()
            .map_err(|e| FfiError::invalid_argument(format!("ipv6_pool {raw:?}: {e}")))?;
        builder = builder.network(|n| n.ipv6_pool(pool));
    }
    for raw in &net.nat64_prefixes {
        let prefix: ipnetwork::Ipv6Network = raw.parse().map_err(|e| {
            FfiError::invalid_argument(format!("nat64_prefixes entry {raw:?}: {e}"))
        })?;
        builder = builder.network(|n| n.nat64_prefix(prefix));
    }

    // DNS configuration. Either nested `dns: {...}` or the legacy flat
    // `dns_rebind_protection` field. The nested form wins.
    let dns_rebind = net
        .dns
        .as_ref()
        .and_then(|d| d.rebind_protection)
        .or(net.dns_rebind_protection);
    let dns_nameservers: Vec<String> = net
        .dns
        .as_ref()
        .map(|d| d.nameservers.clone())
        .unwrap_or_default();
    let dns_query_timeout = net.dns.as_ref().and_then(|d| d.query_timeout_ms);
    if dns_rebind.is_some() || !dns_nameservers.is_empty() || dns_query_timeout.is_some() {
        // Resolve nameservers eagerly so a parse error surfaces here, not
        // inside the builder closure.
        let nameservers: Vec<microsandbox_network::dns::Nameserver> = dns_nameservers
            .iter()
            .map(|s| s.parse::<microsandbox_network::dns::Nameserver>())
            .collect::<Result<_, _>>()
            .map_err(|e| FfiError::invalid_argument(format!("invalid nameserver: {e}")))?;
        builder = builder.network(move |n| {
            n.dns(move |mut d| {
                if let Some(r) = dns_rebind {
                    d = d.rebind_protection(r);
                }
                if !nameservers.is_empty() {
                    d = d.nameservers(nameservers);
                }
                if let Some(ms) = dns_query_timeout {
                    d = d.query_timeout_ms(ms);
                }
                d
            })
        });
    }

    // TLS.
    if let Some(ref tls) = net.tls {
        let bypass = tls.bypass.clone();
        let verify_upstream = tls.verify_upstream;
        let intercepted_ports = tls.intercepted_ports.clone();
        let block_quic = tls.block_quic;
        let ca_cert = tls.ca_cert.clone();
        let ca_key = tls.ca_key.clone();
        let upstream_ca = tls.upstream_ca_certs.clone();
        let scoped_upstream_ca = tls.scoped_upstream_ca_certs.clone();
        let scoped_verify_upstream = tls.scoped_verify_upstream.clone();
        builder = builder.network(move |n| {
            n.tls(move |mut t| {
                for domain in &bypass {
                    t = t.bypass(domain);
                }
                if let Some(v) = verify_upstream {
                    t = t.verify_upstream(v);
                }
                if let Some(ports) = intercepted_ports {
                    t = t.intercepted_ports(ports);
                }
                if let Some(b) = block_quic {
                    t = t.block_quic(b);
                }
                if let Some(ref cert) = ca_cert {
                    t = t.intercept_ca_cert(cert);
                }
                if let Some(ref key) = ca_key {
                    t = t.intercept_ca_key(key);
                }
                for path in &upstream_ca {
                    t = t.upstream_ca_cert(path);
                }
                for scoped in &scoped_upstream_ca {
                    t = t.upstream_ca_cert_for(&scoped.pattern, &scoped.path);
                }
                for scoped in &scoped_verify_upstream {
                    t = t.verify_upstream_for(&scoped.pattern, scoped.verify);
                }
                t
            })
        });
    }

    // Connection ceiling.
    if let Some(max) = net.max_tcp_connections {
        builder = builder.network(move |n| n.max_tcp_connections(max));
    }
    if let Some(max) = net.max_udp_connections {
        builder = builder.network(move |n| n.max_udp_connections(max));
    }
    if let Some(value) = net.max_inbound_tcp_connections {
        builder = builder.network(move |n| n.max_inbound_tcp_connections(value));
    }
    if let Some(size) = net.tcp_accept_queue_size {
        builder = builder.network(move |n| n.tcp_accept_queue_size(size));
    }

    // Strict hostname policy.
    if let Some(strict) = net.strict {
        builder = builder.network(move |n| n.strict(strict));
    }

    // Rate limiters. Validation (empty limiter, zero size/refill, burst
    // without a bucket) happens in the network builder's build step.
    if let Some(ref rate_limiter) = net.rate_limiter {
        let rate_limiter = rate_limiter.clone();
        builder = builder.network(move |n| {
            n.rate_limiter(move |mut r| {
                if let Some(ref limiter) = rate_limiter.egress {
                    r = r.egress(|direction| apply_rate_limiter(direction, limiter));
                }
                if let Some(ref limiter) = rate_limiter.ingress {
                    r = r.ingress(|direction| apply_rate_limiter(direction, limiter));
                }
                r
            })
        });
    }

    // Trust host CA bundles inside the guest.
    if let Some(trust) = net.trust_host_cas {
        builder = builder.network(move |n| n.trust_host_cas(trust));
    }

    // HTTP denial response settings.
    if let Some(http) = net.http.as_ref() {
        builder = builder.network(|n| n.http(|h| h.deny_response(http.deny_response)));
        builder =
            builder.network(|n| n.http(|h| h.deny_response_format(http.deny_response_format)));
        if let Some(message) = http.deny_message.as_ref() {
            let message = message.clone();
            builder = builder.network(move |n| n.http(|h| h.deny_message(message)));
        }
        if let Some(message) = http.network_deny_message.as_ref() {
            let message = message.clone();
            builder = builder.network(move |n| n.http(|h| h.network_deny_message(message)));
        }
        if let Some(message) = http.secret_deny_message.as_ref() {
            let message = message.clone();
            builder = builder.network(move |n| n.http(|h| h.secret_deny_message(message)));
        }
    }

    // Sandbox-wide secret violation action.
    if let Some(ref violation) = net.secret_violation_action {
        let action = parse_violation_action(violation)?;
        builder = builder.network(move |n| n.secret_violation_action(action));
    }

    // Ports nested inside network object.
    for (host, guest) in &net.ports {
        builder = builder.port(*host, *guest);
    }
    for port in &net.port_bindings {
        builder = apply_port_binding(builder, port)?;
    }

    Ok(builder)
}

fn apply_port_binding(
    builder: microsandbox::sandbox::SandboxBuilder,
    port: &PortBindingOpts,
) -> Result<microsandbox::sandbox::SandboxBuilder, FfiError> {
    let bind = port.bind.parse::<IpAddr>().map_err(|_| {
        FfiError::new(
            error_kind::INVALID_CONFIG,
            format!("invalid bind address: {}", port.bind),
        )
    })?;

    Ok(match port.protocol.as_str() {
        "" | "tcp" => builder.port_bind(bind, port.host_port, port.guest_port),
        "udp" => builder.port_udp_bind(bind, port.host_port, port.guest_port),
        other => {
            return Err(FfiError::new(
                error_kind::INVALID_CONFIG,
                format!("invalid port protocol: {other}"),
            ));
        }
    })
}

/// Copy deserialized bucket values onto a rate limiter builder. Bursts are
/// only forwarded when non-zero so an absent JSON field stays "no burst".
fn apply_rate_limiter(
    mut r: microsandbox_network::builder::RateLimiterBuilder,
    opts: &RateLimiterOpts,
) -> microsandbox_network::builder::RateLimiterBuilder {
    if let Some(ref b) = opts.bandwidth {
        r = r.bandwidth(b.size, Duration::from_millis(b.refill_time_ms));
        if b.one_time_burst > 0 {
            r = r.bandwidth_burst(b.one_time_burst);
        }
    }
    if let Some(ref b) = opts.ops {
        r = r.ops(b.size, Duration::from_millis(b.refill_time_ms));
        if b.one_time_burst > 0 {
            r = r.ops_burst(b.one_time_burst);
        }
    }
    r
}

/// Resolve a JSON destination string into the typed enum. Supports the
/// same forms as the Node and Python SDKs.
fn parse_destination(
    s: Option<&str>,
) -> Result<microsandbox_network::policy::Destination, FfiError> {
    use microsandbox_network::policy::{Destination, DestinationGroup};
    Ok(match s {
        None | Some("*") => Destination::Any,
        Some("public") => Destination::Group(DestinationGroup::Public),
        Some("loopback") => Destination::Group(DestinationGroup::Loopback),
        Some("private") => Destination::Group(DestinationGroup::Private),
        Some("link-local") | Some("link_local") => Destination::Group(DestinationGroup::LinkLocal),
        Some("metadata") => Destination::Group(DestinationGroup::Metadata),
        Some("multicast") => Destination::Group(DestinationGroup::Multicast),
        Some("host") => Destination::Group(DestinationGroup::Host),
        Some(s) if s.starts_with('.') => {
            let name = s.parse().map_err(|e| {
                FfiError::invalid_argument(format!("invalid domain suffix {s:?}: {e}"))
            })?;
            Destination::DomainSuffix(name)
        }
        Some(s) if s.contains('/') => {
            let cidr: ipnetwork::IpNetwork = s
                .parse()
                .map_err(|e| FfiError::invalid_argument(format!("invalid CIDR {s:?}: {e}")))?;
            Destination::Cidr(cidr)
        }
        Some(s) => {
            if let Ok(ip) = s.parse::<IpAddr>() {
                let prefix = if ip.is_ipv4() { 32 } else { 128 };
                let cidr = ipnetwork::IpNetwork::new(ip, prefix).map_err(|e| {
                    FfiError::invalid_argument(format!("invalid IP address {s:?}: {e}"))
                })?;
                Destination::Cidr(cidr)
            } else {
                let name = s.parse().map_err(|e| {
                    FfiError::invalid_argument(format!("invalid domain {s:?}: {e}"))
                })?;
                Destination::Domain(name)
            }
        }
    })
}

/// Merge a single `protocol` shorthand and a `protocols` list into a
/// dedup'd Vec (empty = any).
fn parse_protocols(
    single: Option<&str>,
    list: &[String],
) -> Result<Vec<microsandbox_network::policy::Protocol>, FfiError> {
    let mut out: Vec<microsandbox_network::policy::Protocol> = Vec::new();
    if let Some(s) = single {
        out.push(parse_protocol(s)?);
    }
    for s in list {
        let p = parse_protocol(s)?;
        if !out.contains(&p) {
            out.push(p);
        }
    }
    Ok(out)
}

/// Parse a single port or port range into the typed Vec representation.
/// Accepts numbers, `"443"`, or `"8000-9000"`. Empty Vec = any.
fn parse_ports(
    single: Option<&serde_json::Value>,
    list: &[serde_json::Value],
) -> Result<Vec<microsandbox_network::policy::PortRange>, FfiError> {
    let mut out: Vec<microsandbox_network::policy::PortRange> = Vec::new();
    if let Some(v) = single {
        out.push(parse_port_value(v)?);
    }
    for v in list {
        out.push(parse_port_value(v)?);
    }
    Ok(out)
}

fn parse_port_value(
    v: &serde_json::Value,
) -> Result<microsandbox_network::policy::PortRange, FfiError> {
    use microsandbox_network::policy::PortRange;
    match v {
        serde_json::Value::Number(n) => {
            let p = n
                .as_u64()
                .and_then(|p| u16::try_from(p).ok())
                .ok_or_else(|| FfiError::invalid_argument(format!("port out of range: {n}")))?;
            Ok(PortRange { start: p, end: p })
        }
        serde_json::Value::String(s) => parse_port_string(s),
        other => Err(FfiError::invalid_argument(format!(
            "port must be number or string, got {other}"
        ))),
    }
}

fn parse_port_string(s: &str) -> Result<microsandbox_network::policy::PortRange, FfiError> {
    use microsandbox_network::policy::PortRange;
    if let Some((lo, hi)) = s.split_once('-') {
        let start: u16 = lo
            .trim()
            .parse()
            .map_err(|e| FfiError::invalid_argument(format!("invalid port range {s:?}: {e}")))?;
        let end: u16 = hi
            .trim()
            .parse()
            .map_err(|e| FfiError::invalid_argument(format!("invalid port range {s:?}: {e}")))?;
        if start > end {
            return Err(FfiError::invalid_argument(format!(
                "port range start > end: {s:?}"
            )));
        }
        Ok(PortRange { start, end })
    } else {
        let p: u16 = s
            .trim()
            .parse()
            .map_err(|e| FfiError::invalid_argument(format!("invalid port {s:?}: {e}")))?;
        Ok(PortRange { start: p, end: p })
    }
}

fn parse_violation_action(s: &str) -> Result<SecretViolationAction, FfiError> {
    match s {
        "block" => Ok(SecretViolationAction::Block),
        "block-and-log" | "block_and_log" => Ok(SecretViolationAction::BlockAndLog),
        "block-and-terminate" | "block_and_terminate" => {
            Ok(SecretViolationAction::BlockAndTerminate)
        }
        other => Err(FfiError::invalid_argument(format!(
            "unknown violation action: {other}"
        ))),
    }
}

fn parse_log_level(s: &str) -> Result<LogLevel, FfiError> {
    match s.to_ascii_lowercase().as_str() {
        "trace" => Ok(LogLevel::Trace),
        "debug" => Ok(LogLevel::Debug),
        "info" => Ok(LogLevel::Info),
        "warn" => Ok(LogLevel::Warn),
        "error" => Ok(LogLevel::Error),
        other => Err(FfiError::invalid_argument(format!(
            "unknown log level: {other}"
        ))),
    }
}

fn parse_pull_policy(s: &str) -> Result<PullPolicy, FfiError> {
    match s {
        "always" => Ok(PullPolicy::Always),
        "if-missing" | "if_missing" => Ok(PullPolicy::IfMissing),
        "never" => Ok(PullPolicy::Never),
        other => Err(FfiError::invalid_argument(format!(
            "unknown pull policy: {other}"
        ))),
    }
}

fn parse_security_profile(s: &str) -> Result<SecurityProfile, FfiError> {
    match s {
        "" | "default" => Ok(SecurityProfile::Default),
        "restricted" => Ok(SecurityProfile::Restricted),
        other => Err(FfiError::invalid_argument(format!(
            "unknown security profile: {other}"
        ))),
    }
}

fn parse_deployment_profile(s: &str) -> Result<DeploymentProfile, FfiError> {
    match s {
        "" | "single-tenant" | "single_tenant" => Ok(DeploymentProfile::SingleTenant),
        "multi-tenant" | "multi_tenant" => Ok(DeploymentProfile::MultiTenant),
        _ => Err(FfiError::invalid_argument(format!(
            "invalid deployment profile: {s} (expected single-tenant or multi-tenant)"
        ))),
    }
}

/// Apply a structured root disk config to the sandbox builder. Kind and
/// per-kind field combinations are validated here so errors surface as
/// invalid-argument; sizing/kind guards stay in the core builder.
fn apply_root_disk(
    builder: microsandbox::sandbox::SandboxBuilder,
    root_disk: RootDiskOpts,
) -> Result<microsandbox::sandbox::SandboxBuilder, FfiError> {
    match root_disk.kind.as_str() {
        "managed" | "tmpfs" => {
            if root_disk.path.is_some()
                || root_disk.format.is_some()
                || root_disk.fstype.is_some()
                || root_disk.clone.is_some()
            {
                return Err(FfiError::invalid_argument(format!(
                    "path/format/fstype/clone are not valid for a {} root disk",
                    root_disk.kind
                )));
            }
        }
        "disk-image" => {
            if root_disk.path.as_deref().unwrap_or_default().is_empty() {
                return Err(FfiError::invalid_argument(
                    "disk-image root disk requires path",
                ));
            }
            if root_disk.size_mib.is_some() {
                return Err(FfiError::invalid_argument(
                    "size_mib is not valid for a disk-image root disk; resize the image file itself",
                ));
            }
            if root_disk.clone.is_some() {
                return Err(FfiError::invalid_argument(
                    "clone is only valid for a flat root disk",
                ));
            }
        }
        "flat" => {
            if root_disk.path.is_some() || root_disk.format.is_some() {
                return Err(FfiError::invalid_argument(
                    "path/format are not valid for a flat root disk",
                ));
            }
        }
        other => {
            return Err(FfiError::invalid_argument(format!(
                "unknown root disk kind: {other} (expected managed, tmpfs, disk-image, flat)"
            )));
        }
    }
    let format = root_disk
        .format
        .as_deref()
        .map(|f| {
            f.parse::<microsandbox::sandbox::DiskImageFormat>()
                .map_err(FfiError::invalid_argument)
        })
        .transpose()?;
    let clone = root_disk
        .clone
        .as_deref()
        .map(|value| match value {
            "auto" => Ok(microsandbox::sandbox::FlatClone::Auto),
            "copy" => Ok(microsandbox::sandbox::FlatClone::Copy),
            "reflink" => Ok(microsandbox::sandbox::FlatClone::Reflink),
            other => Err(FfiError::invalid_argument(format!(
                "unknown flat clone strategy: {other} (expected auto, copy, reflink)"
            ))),
        })
        .transpose()?;

    Ok(builder.root_disk_with(|mut d| {
        match root_disk.kind.as_str() {
            "tmpfs" => d = d.tmpfs(),
            "disk-image" => d = d.disk_image(root_disk.path.as_deref().unwrap_or_default()),
            "flat" => d = d.flat(),
            _ => {}
        }
        if let Some(size_mib) = root_disk.size_mib {
            d = d.size(size_mib);
        }
        if let Some(format) = format {
            d = d.format(format);
        }
        if let Some(fstype) = root_disk.fstype {
            d = d.fstype(fstype);
        }
        if let Some(clone) = clone {
            d = d.clone_strategy(clone);
        }
        d
    }))
}

fn apply_secret(
    mut builder: microsandbox::sandbox::SandboxBuilder,
    s: &SecretOpts,
) -> Result<microsandbox::sandbox::SandboxBuilder, FfiError> {
    let env_var = s.env_var.clone();
    let value = s.value.clone();
    let allow = s.allow.clone();
    if allow.is_empty() {
        return Err(FfiError::invalid_argument(
            "secret requires at least one allowed host or allowed host pattern",
        ));
    }
    let placeholder = s.placeholder.clone();
    let require_tls = s.require_tls_identity;
    let violation_action = s
        .violation_action
        .as_ref()
        .map(|violation| parse_violation_action(violation))
        .transpose()?;

    builder = builder.secret(move |mut sb| {
        sb = sb.env(&env_var).value(value.clone());
        for host in &allow {
            sb = if host == "*" {
                sb.allow_any_host_dangerous(true)
            } else {
                sb.allow(host)
            };
        }
        for host in &s.passthrough {
            sb = sb.allow_placeholder_for(host);
        }
        if let Some(ref ph) = placeholder {
            sb = sb.placeholder(ph);
        }
        if let Some(req) = require_tls {
            sb = sb.require_tls_identity(req);
        }
        if !s.substitution.header_fields.is_empty() {
            sb = sb.substitute_in_header_fields(s.substitution.header_fields.clone());
        }
        // Apply the explicit enabled/disabled switch after the header list:
        // `substitute_in_header_fields` enables header substitution, so a
        // caller that sets `headers=false` must win regardless of ordering.
        if let Some(headers) = s.substitution.headers {
            sb = sb.substitute_in_headers(headers);
        }
        sb = sb
            .substitute_in_query(s.substitution.query)
            .substitute_in_body(s.substitution.body);
        if let Some(action) = violation_action {
            sb = sb.violation_action(action);
        }
        sb
    });
    Ok(builder)
}

fn apply_patch(
    builder: microsandbox::sandbox::SandboxBuilder,
    p: &PatchOpts,
) -> Result<microsandbox::sandbox::SandboxBuilder, FfiError> {
    use microsandbox::sandbox::Patch;

    let require_path = || {
        p.path
            .clone()
            .ok_or_else(|| FfiError::invalid_argument("patch.path required"))
    };

    let patch = match p.kind.as_str() {
        "text" => Patch::Text {
            path: require_path()?,
            content: p.content.clone().unwrap_or_default(),
            mode: p.mode,
            replace: p.replace,
        },
        "append" => Patch::Append {
            path: require_path()?,
            content: p.content.clone().unwrap_or_default(),
        },
        "mkdir" => Patch::Mkdir {
            path: require_path()?,
            mode: p.mode,
        },
        "remove" => Patch::Remove {
            path: require_path()?,
        },
        "symlink" => Patch::Symlink {
            target: p
                .target
                .clone()
                .ok_or_else(|| FfiError::invalid_argument("patch.target required"))?,
            link: p
                .link
                .clone()
                .ok_or_else(|| FfiError::invalid_argument("patch.link required"))?,
            replace: p.replace,
        },
        "copy_file" => Patch::CopyFile {
            src: p
                .src
                .clone()
                .ok_or_else(|| FfiError::invalid_argument("patch.src required"))?
                .into(),
            dst: p
                .dst
                .clone()
                .ok_or_else(|| FfiError::invalid_argument("patch.dst required"))?,
            mode: p.mode,
            replace: p.replace,
        },
        "copy_dir" => Patch::CopyDir {
            src: p
                .src
                .clone()
                .ok_or_else(|| FfiError::invalid_argument("patch.src required"))?
                .into(),
            dst: p
                .dst
                .clone()
                .ok_or_else(|| FfiError::invalid_argument("patch.dst required"))?,
            replace: p.replace,
        },
        other => {
            return Err(FfiError::invalid_argument(format!(
                "unknown patch kind: {other}"
            )));
        }
    };
    Ok(builder.add_patch(patch))
}

fn apply_volume(
    builder: microsandbox::sandbox::SandboxBuilder,
    guest_path: &str,
    m: &MountSpec,
) -> Result<microsandbox::sandbox::SandboxBuilder, FfiError> {
    let mount = volume_mount(guest_path, m)?;
    Ok(builder.volume(guest_path, |_| mount))
}

fn volume_mount(
    guest_path: &str,
    m: &MountSpec,
) -> Result<microsandbox::sandbox::MountBuilder, FfiError> {
    // Disk mounts have additional fields that need to be parsed before
    // entering the closure (so `?` works cleanly on the format string).
    let disk_format = if let Some(ref f) = m.format {
        Some(
            f.parse::<microsandbox::sandbox::DiskImageFormat>()
                .map_err(|e| {
                    FfiError::invalid_argument(format!("invalid disk format {f:?}: {e}"))
                })?,
        )
    } else {
        None
    };

    // Pre-parse the policy strings so FFI errors fire before we touch the
    // builder. Combo validation (e.g. `Off + Mirror`, policies on tmpfs)
    // happens later inside `MountBuilder::build()`.
    let stat_virt = m
        .stat_virtualization
        .as_deref()
        .map(parse_stat_virt)
        .transpose()?;
    let host_perms = m
        .host_permissions
        .as_deref()
        .map(parse_host_perms)
        .transpose()?;

    let bind = m.bind.clone();
    let named = m.named.clone();
    let tmpfs = m.tmpfs;
    let disk = m.disk.clone();
    let fstype = m.fstype.clone();
    let readonly = m.readonly;
    let noexec = m.noexec;
    let nosuid = m.nosuid;
    let nodev = m.nodev;
    let size_mib = m.size_mib;
    let quota_mib = m.quota_mib;
    let override_uid = m.override_uid;
    let override_gid = m.override_gid;
    let raw_named_mode = m.named_mode.clone();
    let raw_named_kind = m.named_kind.clone();

    if let Some(kind) = m.owned.as_deref() {
        // Reject mixed sources at the native boundary as well as in Go. The
        // ownership selector must never become a named or host-backed mount.
        if bind.is_some()
            || named.is_some()
            || tmpfs
            || disk.is_some()
            || raw_named_mode.is_some()
            || raw_named_kind.is_some()
            || m.format.is_some()
            || fstype.is_some()
        {
            return Err(FfiError::invalid_argument(
                "owned mount cannot specify a source, name, mode, format or fstype",
            ));
        }
        if !matches!(kind, "dir" | "disk") {
            return Err(FfiError::invalid_argument(
                "owned volume kind must be dir or disk",
            ));
        }
        if override_uid.is_some() != override_gid.is_some() {
            return Err(FfiError::invalid_argument(
                "override_uid and override_gid must be specified together",
            ));
        }
        let mut mount =
            microsandbox::sandbox::MountBuilder::new(guest_path).owned_with(|mut owned| {
                owned = if kind == "disk" {
                    owned.disk()
                } else {
                    owned.directory()
                };
                if let Some(size) = size_mib {
                    owned = owned.size(size);
                }
                if let Some(quota) = quota_mib {
                    owned = owned.quota(quota);
                }
                owned
            });
        if readonly {
            mount = mount.readonly();
        }
        if noexec {
            mount = mount.noexec();
        }
        if nosuid {
            mount = mount.nosuid();
        }
        if nodev {
            mount = mount.nodev();
        }
        if let Some(policy) = stat_virt {
            mount = mount.stat_virtualization(policy);
        }
        if let Some(policy) = host_perms {
            mount = mount.host_permissions(policy);
        }
        if let (Some(uid), Some(gid)) = (override_uid, override_gid) {
            mount = mount.owner(uid, gid);
        }
        return Ok(mount);
    }

    let kinds_set: u8 =
        bind.is_some() as u8 + named.is_some() as u8 + tmpfs as u8 + disk.is_some() as u8;
    if kinds_set > 1 {
        return Err(FfiError::invalid_argument(
            "mount must specify exactly one of: bind, named, tmpfs, disk",
        ));
    }

    let named_mode = if named.is_some() {
        raw_named_mode
            .as_deref()
            .map(parse_named_mode)
            .transpose()?
    } else {
        None
    };
    let named_kind = if named.is_some() {
        raw_named_kind
            .as_deref()
            .map(parse_volume_kind)
            .transpose()?
    } else {
        None
    };
    let needs_named_create_options = raw_named_mode.is_some()
        || raw_named_kind.is_some()
        || size_mib.is_some()
        || quota_mib.is_some();
    if size_mib.is_some() && !tmpfs && named.is_none() {
        return Err(FfiError::invalid_argument(
            "size_mib is only valid for tmpfs mounts or named volume provisioning",
        ));
    }
    if quota_mib.is_some() && bind.is_none() && named.is_none() {
        return Err(FfiError::invalid_argument(
            "quota_mib is only valid for bind mounts or named volume provisioning",
        ));
    }
    if override_uid.is_some() != override_gid.is_some() {
        return Err(FfiError::invalid_argument(
            "override_uid and override_gid must be specified together",
        ));
    }
    if override_uid.is_some() && bind.is_none() && named.is_none() {
        return Err(FfiError::invalid_argument(
            "override_uid/override_gid are only valid for bind or named mounts",
        ));
    }

    let mb = microsandbox::sandbox::MountBuilder::new(guest_path);
    Ok({
        let mut mb = if let Some(ref host) = bind {
            // A caller-provided guest-write quota overrides the protective
            // default; None keeps it.
            let mut b = mb.bind(host);
            if let Some(quota) = quota_mib {
                b = b.quota(quota);
            }
            b
        } else if let Some(ref name) = named {
            if needs_named_create_options {
                mb.named_with(name, |mut nb| {
                    nb = match named_mode.unwrap_or(FfiNamedMode::Existing) {
                        FfiNamedMode::Existing => nb.existing(),
                        FfiNamedMode::Create => nb.create(),
                        FfiNamedMode::EnsureExists => nb.ensure_exists(),
                    };
                    nb = match named_kind.unwrap_or(VolumeKind::Directory) {
                        VolumeKind::Directory => nb.directory(),
                        VolumeKind::Disk => nb.disk(),
                    };
                    if let Some(siz) = size_mib {
                        nb = nb.size(siz);
                    }
                    if let Some(quota) = quota_mib {
                        nb = nb.quota(quota);
                    }
                    nb
                })
            } else {
                mb.named(name)
            }
        } else if tmpfs {
            mb.tmpfs()
        } else if let Some(ref host) = disk {
            mb.disk(host)
        } else {
            mb
        };
        if let Some(format) = disk_format {
            mb = mb.format(format);
        }
        if let Some(ref ft) = fstype {
            mb = mb.fstype(ft);
        }
        if readonly {
            mb = mb.readonly();
        }
        if noexec {
            mb = mb.noexec();
        }
        if nosuid {
            mb = mb.nosuid();
        }
        if nodev {
            mb = mb.nodev();
        }
        if tmpfs && let Some(siz) = size_mib {
            mb = mb.size(siz);
        }
        if let Some(p) = stat_virt {
            mb = mb.stat_virtualization(p);
        }
        if let Some(p) = host_perms {
            mb = mb.host_permissions(p);
        }
        if let (Some(uid), Some(gid)) = (override_uid, override_gid) {
            mb = mb.owner(uid, gid);
        }
        mb
    })
}

fn parse_named_mode(s: &str) -> Result<FfiNamedMode, FfiError> {
    match s {
        "" | "existing" => Ok(FfiNamedMode::Existing),
        "create" => Ok(FfiNamedMode::Create),
        "ensure-exists" | "ensure_exists" => Ok(FfiNamedMode::EnsureExists),
        other => Err(FfiError::invalid_argument(format!(
            "invalid named volume mode {other:?} (expected existing|create|ensure-exists)"
        ))),
    }
}

fn parse_volume_kind(s: &str) -> Result<VolumeKind, FfiError> {
    match s {
        "" | "dir" | "directory" => Ok(VolumeKind::Directory),
        "disk" => Ok(VolumeKind::Disk),
        other => Err(FfiError::invalid_argument(format!(
            "invalid volume kind {other:?} (expected dir|disk)"
        ))),
    }
}

fn parse_stat_virt(s: &str) -> Result<microsandbox::sandbox::StatVirtualization, FfiError> {
    match s {
        "strict" => Ok(microsandbox::sandbox::StatVirtualization::Strict),
        "relaxed" => Ok(microsandbox::sandbox::StatVirtualization::Relaxed),
        "off" => Ok(microsandbox::sandbox::StatVirtualization::Off),
        other => Err(FfiError::invalid_argument(format!(
            "invalid stat_virtualization {other:?} (expected strict|relaxed|off)"
        ))),
    }
}

fn parse_host_perms(s: &str) -> Result<microsandbox::sandbox::HostPermissions, FfiError> {
    match s {
        "private" => Ok(microsandbox::sandbox::HostPermissions::Private),
        "mirror" => Ok(microsandbox::sandbox::HostPermissions::Mirror),
        other => Err(FfiError::invalid_argument(format!(
            "invalid host_permissions {other:?} (expected private|mirror)"
        ))),
    }
}

fn parse_action(s: &str) -> Result<microsandbox_network::policy::Action, FfiError> {
    match s {
        "allow" => Ok(microsandbox_network::policy::Action::Allow),
        "deny" => Ok(microsandbox_network::policy::Action::Deny),
        other => Err(FfiError::invalid_argument(format!(
            "unknown action: {other}"
        ))),
    }
}

fn parse_protocol(s: &str) -> Result<microsandbox_network::policy::Protocol, FfiError> {
    match s {
        "tcp" => Ok(microsandbox_network::policy::Protocol::Tcp),
        "udp" => Ok(microsandbox_network::policy::Protocol::Udp),
        "icmpv4" => Ok(microsandbox_network::policy::Protocol::Icmpv4),
        "icmpv6" => Ok(microsandbox_network::policy::Protocol::Icmpv6),
        other => Err(FfiError::invalid_argument(format!(
            "unknown protocol: {other}"
        ))),
    }
}

// ---------------------------------------------------------------------------
// Sandbox — create
//
// Input:
//   name: null-terminated C string, owned by caller (Go), borrowed for call.
//   opts_json: JSON object. Owned by caller, borrowed for call.
// Output on success: {"handle": <u64>}
// The caller MUST eventually call `msb_sandbox_close(handle)` to release.
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_create(
    cancel_id: u64,
    name: *const c_char,
    opts_json: *const c_char,
    connect_or_create: bool,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let name = unsafe { cstr(name) }?;
        let opts_raw = unsafe { cstr(opts_json) }?;
        let mut opts: SandboxCreateOpts = serde_json::from_str(&opts_raw)
            .map_err(|e| FfiError::invalid_argument(format!("invalid opts JSON: {e}")))?;
        let rlimits = decode_go_rlimits(std::mem::take(&mut opts.rlimits))?;

        let context = match opts.context_handle {
            Some(handle) => context::get(handle)?,
            None => microsandbox::context::configured_context(),
        };

        // Pre-parse pull policy / log level / violation action so any error
        // surfaces from the synchronous prologue, not inside the async block.
        let pull_policy = match opts.pull_policy.as_deref() {
            Some(s) => Some(parse_pull_policy(s)?),
            None => None,
        };
        let log_level = match opts.log_level.as_deref() {
            Some(s) => Some(parse_log_level(s)?),
            None => None,
        };
        let security_profile = match opts.security_profile.as_deref() {
            Some(s) => Some(parse_security_profile(s)?),
            None => None,
        };
        let deployment_profile = match opts.deployment_profile.as_deref() {
            Some(s) => Some(parse_deployment_profile(s)?),
            None => None,
        };

        Ok(Box::pin(async move {
            let mut builder = Sandbox::ctx(context.as_ref()).builder(&name);

            if opts.root_disk.is_some() && opts.oci_upper_size_mib.is_some() {
                return Err(FfiError::invalid_argument(
                    "root_disk and oci_upper_size_mib are mutually exclusive",
                ));
            }

            if opts.image_bind.is_some() && opts.image.is_some() {
                return Err(FfiError::invalid_argument(
                    "image_bind is mutually exclusive with image and snapshot",
                ));
            }
            if let Some(img) = opts.image {
                if let Some(fstype) = opts.image_fstype {
                    builder = builder.image_with(|i| i.disk(img).fstype(fstype));
                } else {
                    builder = builder.image(img.as_str());
                }
            }
            if let Some(bind_path) = opts.image_bind {
                builder = builder.image_with(|i| i.bind(bind_path));
            }
            if let Some(root_disk) = opts.root_disk {
                builder = apply_root_disk(builder, root_disk)?;
            }
            if let Some(size_mib) = opts.oci_upper_size_mib {
                // Deprecated flat spelling: managed root disk of that size.
                builder = builder.root_disk(size_mib);
            }

            if let Some(m) = opts.memory_mib {
                builder = builder.memory(m);
            }
            if let Some(c) = opts.cpus {
                builder = builder.cpus(c);
            }
            if let Some(m) = opts.max_memory_mib {
                builder = builder.max_memory(m);
            }
            if let Some(c) = opts.max_cpus {
                builder = builder.max_cpus(c);
            }
            if let Some(cpu_placement) = opts.cpu_placement {
                let policy = cpu_placement
                    .parse::<microsandbox::sandbox::CpuPlacement>()
                    .map_err(FfiError::invalid_argument)?;
                builder = builder.cpu_placement(policy);
            }
            if let Some(placement_profile) = opts.placement_profile {
                builder = builder.placement_profile(placement_profile);
            }
            if let Some(enabled) = opts.nested_virt {
                builder = builder.nested_virt(enabled);
            }
            if let Some(thp) = opts.thp {
                let policy = thp
                    .parse::<microsandbox::sandbox::TransparentHugePagePolicy>()
                    .map_err(FfiError::invalid_argument)?;
                builder = builder.thp(policy);
            }

            if let Some(w) = opts.workdir {
                builder = builder.workdir(w);
            }
            if let Some(s) = opts.shell {
                builder = builder.shell(s);
            }
            if let Some(h) = opts.hostname {
                builder = builder.hostname(h);
            }
            if let Some(u) = opts.user {
                builder = builder.user(u);
            }
            if let Some(profile) = security_profile {
                builder = builder.security(profile);
            }
            if let Some(profile) = deployment_profile {
                builder = builder.deployment_profile(profile);
            }
            if let Some(timeout_ms) = opts.replace_with_timeout_ms {
                builder =
                    builder.replace_with_timeout(std::time::Duration::from_millis(timeout_ms));
            } else if opts.replace {
                builder = builder.replace();
            }
            if opts.ephemeral {
                builder = builder.ephemeral(true);
            }
            if let Some(entrypoint) = opts.entrypoint {
                builder = builder.entrypoint(entrypoint);
            }
            if let Some(cmd) = opts.cmd {
                builder = builder.cmd(cmd);
            }
            if let Some(init) = opts.init {
                let args = init.args;
                let env = init.env;
                builder = builder.init_with(init.cmd, |i| i.args(args).envs(env));
            }
            if let Some(level) = log_level {
                builder = builder.log_level(level);
            }
            if let Some(selectors) = opts.record_events {
                builder = builder.record_events(selectors);
            }
            if opts.quiet_logs {
                builder = builder.quiet_logs();
            }
            for (k, v) in opts.scripts {
                builder = builder.script(k, v);
            }
            if let Some(policy) = pull_policy {
                builder = builder.pull_policy(policy);
            }
            if let Some(secs) = opts.max_duration_secs
                && secs > 0
            {
                builder = builder.max_duration(std::time::Duration::from_secs(secs));
            }
            if let Some(secs) = opts.idle_timeout_secs
                && secs > 0
            {
                builder = builder.idle_timeout(std::time::Duration::from_secs(secs));
            }
            if let Some(ms) = opts.metrics_sample_interval_ms {
                builder = builder.metrics_sample_interval(std::time::Duration::from_millis(ms));
            }
            if opts.disable_metrics_sample.unwrap_or(false) {
                builder = builder.disable_metrics_sample();
            }
            builder = builder.rlimits(rlimits);
            // `registry` overwrites insecure and ca_certs wholesale, so all
            // three overrides have to be applied in one call.
            let registry_auth =
                requested_registry_auth(opts.registry_auth, opts.registry_anonymous)?;
            let registry_insecure = opts.registry_insecure;
            let registry_ca_certs = opts.registry_ca_certs;
            if registry_auth.is_some() || registry_insecure || !registry_ca_certs.is_empty() {
                builder = builder.registry(|mut r| {
                    if let Some(auth) = registry_auth {
                        r = r.auth(auth);
                    }
                    if registry_insecure {
                        r = r.insecure();
                    }
                    for pem in registry_ca_certs {
                        r = r.ca_certs(pem.into_bytes());
                    }
                    r
                });
            }
            if let Some(env) = opts.env {
                builder = builder.envs(env);
            }
            builder = builder.labels(opts.labels);
            // Top-level ports.
            for (host, guest) in &opts.ports {
                builder = builder.port(*host, *guest);
            }
            for (host, guest) in &opts.ports_udp {
                builder = builder.port_udp(*host, *guest);
            }
            for port in &opts.port_bindings {
                builder = apply_port_binding(builder, port)?;
            }
            for route in opts.vsock {
                builder = match route.socket_type.as_str() {
                    "" | "stream" => builder.vsock(route.host_socket, route.port),
                    "dgram" => builder.vsock_dgram(route.host_socket, route.port),
                    other => {
                        return Err(FfiError::new(
                            error_kind::INVALID_CONFIG,
                            format!("invalid vsock socket type: {other}"),
                        ));
                    }
                };
            }
            // Network (policy, DNS, TLS, ports-in-network).
            if let Some(ref net) = opts.network {
                builder = apply_network(builder, net)?;
            }
            if let Some(proxy) = opts.proxy {
                builder = apply_outbound_proxy(builder, proxy)?;
            }
            // Secrets.
            if !opts.allow_secret_placeholders_for.is_empty() {
                builder =
                    builder.secrets(|s| s.passthrough_hosts(opts.allow_secret_placeholders_for));
            }
            for s in &opts.secrets {
                builder = apply_secret(builder, s)?;
            }
            // Patches.
            for p in &opts.patches {
                builder = apply_patch(builder, p)?;
            }
            // Volume mounts.
            for (guest_path, mount) in &opts.volumes {
                builder = apply_volume(builder, guest_path, mount)?;
            }

            let sandbox = if connect_or_create {
                builder.detached(opts.detached).connect_or_create().await?
            } else if let Some(progress) = opts.creation_progress {
                creation_progress::create(builder.detached(opts.detached), progress).await?
            } else if opts.detached {
                builder.create_detached().await?
            } else {
                builder.create().await?
            };
            let backend_kind = sandbox.context_kind().as_str();
            let id = sandbox.id().to_string();
            let handle = register(sandbox)?;
            Ok(serde_json::json!({
                "handle": handle,
                "backend_kind": backend_kind,
                "id": id,
            })
            .to_string())
        }))
    })
}

// ---------------------------------------------------------------------------
// Sandbox — lookup (name-addressed SandboxRecord metadata)
//
// Returns the persisted DB record for a sandbox without connecting. If you want a
// live `Sandbox`, call `msb_sandbox_connect(name)` instead.
// Output: {"name","status","config_json","created_at_unix","updated_at_unix","pid"}
// ---------------------------------------------------------------------------

fn sandbox_status_str(s: microsandbox::sandbox::SandboxStatus) -> &'static str {
    use microsandbox::sandbox::SandboxStatus::*;
    match s {
        Created => "created",
        Starting => "starting",
        Running => "running",
        Draining => "draining",
        Paused => "paused",
        Stopped => "stopped",
        Crashed => "crashed",
    }
}

fn parse_sandbox_status(status: &str) -> Result<microsandbox::sandbox::SandboxStatus, FfiError> {
    use microsandbox::sandbox::SandboxStatus;
    match status {
        "created" => Ok(SandboxStatus::Created),
        "starting" => Ok(SandboxStatus::Starting),
        "running" => Ok(SandboxStatus::Running),
        "draining" => Ok(SandboxStatus::Draining),
        "paused" => Ok(SandboxStatus::Paused),
        "stopped" => Ok(SandboxStatus::Stopped),
        "crashed" => Ok(SandboxStatus::Crashed),
        other => Err(FfiError::invalid_argument(format!(
            "invalid sandbox status {other:?}"
        ))),
    }
}

fn sandbox_stop_result_json(result: microsandbox::sandbox::SandboxStopResult) -> String {
    let source = result
        .source
        .map(serde_json::Value::String)
        .unwrap_or(serde_json::Value::Null);

    serde_json::json!({
        "name": result.name,
        "status": sandbox_status_str(result.status),
        "exit_code": result.exit_code,
        "signal": result.signal,
        "observed_at_unix": result.observed_at.timestamp(),
        "source": source,
    })
    .to_string()
}

fn sandbox_ping_result_json(result: microsandbox::sandbox::SandboxPingResult) -> String {
    serde_json::json!({
        "name": result.name,
        "latency_ms": result.latency.as_secs_f64() * 1000.0,
    })
    .to_string()
}

fn sandbox_touch_result_json(result: microsandbox::sandbox::SandboxTouchResult) -> String {
    serde_json::json!({
        "name": result.name,
        "activity_seq": result.activity_seq,
    })
    .to_string()
}

/// Wire shape for `msb_sandbox_modify` / `msb_sandbox_handle_modify`. The
/// patch is the canonical serde shape of `SandboxModificationPatch`.
#[derive(serde::Deserialize)]
struct SandboxModifyOpts {
    #[serde(default)]
    patch: microsandbox::sandbox::SandboxModificationPatch,
    #[serde(default)]
    policy: Option<String>,
    #[serde(default)]
    dry_run: bool,
}

/// Capability marker: this library's modify patch understands `mounts` and
/// `mounts_remove`. Older libraries lack the symbol and would ignore the fields.
#[unsafe(no_mangle)]
pub extern "C" fn msb_sandbox_modify_mounts_supported() -> bool {
    true
}

fn parse_sandbox_modify_opts(raw: &str) -> Result<SandboxModifyOpts, FfiError> {
    serde_json::from_str(raw)
        .map_err(|e| FfiError::invalid_argument(format!("invalid modify opts JSON: {e}")))
}

fn parse_modify_policy(
    policy: Option<&str>,
) -> Result<microsandbox::sandbox::ModificationPolicy, FfiError> {
    use microsandbox::sandbox::ModificationPolicy;
    match policy.unwrap_or("no_restart") {
        "no_restart" => Ok(ModificationPolicy::NoRestart),
        "next_start" => Ok(ModificationPolicy::NextStart),
        "restart" => Ok(ModificationPolicy::Restart),
        other => Err(FfiError::invalid_argument(format!(
            "unknown modify policy {other:?}; expected \"no_restart\", \"next_start\", or \"restart\""
        ))),
    }
}

fn configure_modify(
    builder: microsandbox::sandbox::SandboxModificationBuilder,
    patch: microsandbox::sandbox::SandboxModificationPatch,
    policy: microsandbox::sandbox::ModificationPolicy,
) -> microsandbox::sandbox::SandboxModificationBuilder {
    use microsandbox::sandbox::ModificationPolicy;
    let builder = builder.with_patch(patch);
    match policy {
        ModificationPolicy::NoRestart => builder,
        ModificationPolicy::NextStart => builder.next_start(),
        ModificationPolicy::Restart => builder.restart(),
    }
}

async fn run_modify(
    builder: microsandbox::sandbox::SandboxModificationBuilder,
    dry_run: bool,
) -> Result<String, FfiError> {
    let plan = if dry_run {
        builder.dry_run().await
    } else {
        builder.apply().await
    }
    .map_err(FfiError::from)?;
    serde_json::to_string(&plan)
        .map_err(|e| FfiError::internal(format!("serialize modification plan: {e}")))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_lookup(
    cancel_id: u64,
    name: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let name = unsafe { cstr(name) }?;
        Ok(Box::pin(async move {
            let h = sandbox_record(&name).await.map_err(FfiError::from)?;
            Ok(serde_json::json!({
                "id": h.id().to_string(),
                "name": h.name(),
                "status": sandbox_status_str(h.status_snapshot()),
                "config_json": h.config_json(),
                "created_at_unix": h.created_at().map(|t| t.timestamp()),
                "updated_at_unix": h.updated_at().map(|t| t.timestamp()),
                "backend_kind": h.context_kind().as_str(),
            })
            .to_string())
        }))
    })
}

// ---------------------------------------------------------------------------
// Sandbox — connect (name → live handle)
//
// Looks up the sandbox by name and connects to its running agent, returning
// a freshly registered u64 handle.
// Output: {"handle": <u64>}
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_connect(
    cancel_id: u64,
    name: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let name = unsafe { cstr(name) }?;
        Ok(Box::pin(async move {
            let sb = sandbox_record(&name).await?.connect().await?;
            let backend_kind = sb.context_kind().as_str();
            let id = sb.id().to_string();
            let handle = register(sb)?;
            Ok(serde_json::json!({
                "handle": handle,
                "backend_kind": backend_kind,
                "id": id,
            })
            .to_string())
        }))
    })
}

// ---------------------------------------------------------------------------
// Sandbox — start from a DB record
//
// Boots a sandbox that is persisted but not running. `detached` controls
// whether the lifecycle is owned by this handle (detached=true leaves the
// VM alive when the handle drops).
// Output: {"handle": <u64>}
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_start(
    cancel_id: u64,
    name: *const c_char,
    detached: bool,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let name = unsafe { cstr(name) }?;
        Ok(Box::pin(async move {
            let h = sandbox_record(&name).await.map_err(FfiError::from)?;
            let sb = if detached {
                h.start_detached().await.map_err(FfiError::from)?
            } else {
                h.start().await.map_err(FfiError::from)?
            };
            let backend_kind = sb.context_kind().as_str();
            let id = sb.id().to_string();
            let handle = register(sb)?;
            Ok(serde_json::json!({
                "handle": handle,
                "backend_kind": backend_kind,
                "id": id,
            })
            .to_string())
        }))
    })
}

#[derive(Default, serde::Deserialize)]
struct SandboxHandleLifecycleOpts {
    #[serde(default)]
    detached: bool,
    #[serde(default)]
    force: bool,
    timeout_ms: Option<u64>,
    status: Option<String>,
}

// Provider observations serve the existing metadata FFI while resource wrappers migrate.
async fn sandbox_record(
    name: &str,
) -> microsandbox::MicrosandboxResult<microsandbox::sandbox::SandboxRecord> {
    let context = microsandbox::context::configured_context();
    context.sandbox_ops().get(context.clone(), name).await
}

async fn identified_sandbox_handle(
    name: &str,
    expected_id: &str,
) -> Result<microsandbox::sandbox::SandboxRecord, FfiError> {
    let handle = sandbox_record(name).await.map_err(FfiError::from)?;
    resize::ensure_expected_identity(name, expected_id, handle.id().to_string())?;
    Ok(handle)
}

/// Include catalog lookup in the same deadline as graceful completion. In particular, an
/// explicit zero must not poll lookup (which may reconcile catalog/runtime state).
async fn stop_identified_with_timeout<L>(
    name: &str,
    identity: &str,
    timeout: Duration,
    lookup: L,
) -> Result<(), FfiError>
where
    L: Future<Output = Result<microsandbox::sandbox::SandboxRecord, FfiError>>,
{
    let expired = || {
        FfiError::from(MicrosandboxError::StopTimeout {
            name: name.to_string(),
            identity: identity.to_string(),
            timeout,
        })
    };
    if timeout.is_zero() {
        return Err(expired());
    }
    tokio::time::timeout(timeout, async {
        let handle = lookup.await?;
        // Do not restart the budget after lookup; the outer deadline covers both stages.
        handle.stop().await.map_err(FfiError::from)
    })
    .await
    .map_err(|_| expired())?
}

fn registered_sandbox_json(sandbox: Sandbox) -> Result<String, FfiError> {
    let backend_kind = sandbox.context_kind().as_str();
    let id = sandbox.id().to_string();
    let handle = register(sandbox)?;
    Ok(serde_json::json!({
        "handle": handle,
        "backend_kind": backend_kind,
        "id": id,
    })
    .to_string())
}

/// Identity-safe lifecycle dispatch for Go `SandboxRecord` receivers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_handle_lifecycle(
    cancel_id: u64,
    name: *const c_char,
    expected_id: *const c_char,
    operation: *const c_char,
    opts_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    // A successful allocation is not transferred until write_output succeeds.
    // Keep a rollback token for cancellation/output errors on the new named lookup path.
    let published = std::sync::Arc::new(AtomicU64::new(0));
    let publication = published.clone();
    let result = run_c(cancel_id, buf, buf_len, || {
        let name = unsafe { cstr(name) }?;
        let expected_id = unsafe { cstr(expected_id) }?;
        let operation = unsafe { cstr(operation) }?;
        let opts_raw = unsafe { cstr(opts_json) }?;
        let opts: SandboxHandleLifecycleOpts =
            serde_json::from_str(&opts_raw).map_err(|error| {
                FfiError::invalid_argument(format!("invalid lifecycle opts: {error}"))
            })?;

        let running_lookup = matches!(operation.as_str(), "get" | "get_running").then(|| {
            let context = microsandbox::context::configured_context();
            Sandbox::ctx(context.as_ref())
        });
        Ok(Box::pin(async move {
            if let Some(sandboxes) = running_lookup {
                if !expected_id.is_empty() || opts.detached {
                    return Err(FfiError::invalid_argument(
                        "get/get_running select by name and do not accept detached mode",
                    ));
                }
                let sandbox = if operation == "get" {
                    sandboxes.get(&name).await?
                } else {
                    sandboxes.get_running(&name).await?
                };
                let backend_kind = sandbox.context_kind().as_str();
                let id = sandbox.id().to_string();
                let handle = register(sandbox)?;
                publication.store(handle, Ordering::Release);
                return Ok(serde_json::json!({
                    "handle": handle, "backend_kind": backend_kind, "id": id,
                })
                .to_string());
            }
            if operation == "stop_with_timeout" {
                let timeout = opts.timeout_ms.ok_or_else(|| {
                    FfiError::invalid_argument("stop_with_timeout requires timeout_ms")
                })?;
                stop_identified_with_timeout(
                    &name,
                    &expected_id,
                    Duration::from_millis(timeout),
                    identified_sandbox_handle(&name, &expected_id),
                )
                .await?;
                return Ok(r#"{"ok":true}"#.to_string());
            }
            let handle = identified_sandbox_handle(&name, &expected_id).await?;
            match operation.as_str() {
                "refresh" => Ok(sandbox_handle_json(&handle)),
                "connect" => registered_sandbox_json(handle.connect().await?),
                "start" => {
                    let sandbox = if opts.detached {
                        handle.start_detached().await?
                    } else {
                        handle.start().await?
                    };
                    registered_sandbox_json(sandbox)
                }
                "connect_or_start" => {
                    let sandbox = if opts.detached {
                        handle.connect_or_start_detached().await?
                    } else {
                        handle.connect_or_start().await?
                    };
                    registered_sandbox_json(sandbox)
                }
                "stop" => {
                    match opts.timeout_ms {
                        Some(timeout_ms) => {
                            handle
                                .stop_with_timeout(Duration::from_millis(timeout_ms))
                                .await?;
                        }
                        None => handle.stop().await?,
                    }
                    Ok(r#"{"ok":true}"#.to_string())
                }
                "stop_gracefully" => {
                    handle.stop().await?;
                    Ok(r#"{"ok":true}"#.to_string())
                }
                "request_stop" => {
                    handle.request_stop().await?;
                    Ok(r#"{"ok":true}"#.to_string())
                }
                "kill" => {
                    handle
                        .kill_with_timeout(Duration::from_millis(opts.timeout_ms.unwrap_or(5_000)))
                        .await?;
                    Ok(r#"{"ok":true}"#.to_string())
                }
                "request_kill" => {
                    handle.request_kill().await?;
                    Ok(r#"{"ok":true}"#.to_string())
                }
                "request_drain" => {
                    handle.request_drain().await?;
                    Ok(r#"{"ok":true}"#.to_string())
                }
                "wait_until_stopped" => {
                    Ok(sandbox_stop_result_json(handle.wait_until_stopped().await?))
                }
                "wait_for_status" => {
                    let status = opts.status.as_deref().ok_or_else(|| {
                        FfiError::invalid_argument("wait_for_status requires status")
                    })?;
                    let status = parse_sandbox_status(status)?;
                    Ok(sandbox_handle_json(&handle.wait_for_status(status).await?))
                }
                "restart" => {
                    let mut options = microsandbox::sandbox::RestartOptions {
                        force: opts.force,
                        detached: opts.detached,
                        ..Default::default()
                    };
                    if let Some(timeout_ms) = opts.timeout_ms {
                        options.timeout = Duration::from_millis(timeout_ms);
                    }
                    registered_sandbox_json(handle.restart_with(options).await?)
                }
                "remove" => {
                    handle.remove().await?;
                    Ok(r#"{"ok":true}"#.to_string())
                }
                "destroy" => {
                    let mut options = microsandbox::sandbox::DestroyOptions {
                        force: opts.force,
                        ..Default::default()
                    };
                    if let Some(timeout_ms) = opts.timeout_ms {
                        options.timeout = Duration::from_millis(timeout_ms);
                    }
                    handle.destroy_with(options).await?;
                    Ok(r#"{"ok":true}"#.to_string())
                }
                other => Err(FfiError::invalid_argument(format!(
                    "unknown sandbox lifecycle operation {other:?}"
                ))),
            }
        }))
    });
    if !result.is_null() {
        let handle = published.load(Ordering::Acquire);
        if handle != 0 {
            let _ = remove(handle);
        }
    }
    result
}

// ---------------------------------------------------------------------------
// Sandbox — stop / kill by name (no live handle required)
//
// Operates on the DB
// record directly; does not require the caller to hold a live Sandbox.
// Output: {"ok":true}
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_handle_stop(
    cancel_id: u64,
    name: *const c_char,
    timeout_ms: u64,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let name = unsafe { cstr(name) }?;
        Ok(Box::pin(async move {
            let h = sandbox_record(&name).await.map_err(FfiError::from)?;
            h.stop_with_timeout(Duration::from_millis(timeout_ms))
                .await
                .map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_handle_pause(
    cancel_id: u64,
    name: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let name = unsafe { cstr(name) }?;
        Ok(Box::pin(async move {
            let sb = Sandbox::get_for_control(&name)
                .await
                .map_err(FfiError::from)?;
            sb.pause().await.map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_handle_resume(
    cancel_id: u64,
    name: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let name = unsafe { cstr(name) }?;
        Ok(Box::pin(async move {
            let sb = Sandbox::get_for_control(&name)
                .await
                .map_err(FfiError::from)?;
            sb.resume().await.map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_handle_request_stop(
    cancel_id: u64,
    name: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let name = unsafe { cstr(name) }?;
        Ok(Box::pin(async move {
            let h = sandbox_record(&name).await.map_err(FfiError::from)?;
            h.request_stop().await.map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_handle_kill(
    cancel_id: u64,
    name: *const c_char,
    timeout_ms: u64,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let name = unsafe { cstr(name) }?;
        Ok(Box::pin(async move {
            let h = sandbox_record(&name).await.map_err(FfiError::from)?;
            h.kill_with_timeout(Duration::from_millis(timeout_ms))
                .await
                .map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_handle_request_kill(
    cancel_id: u64,
    name: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let name = unsafe { cstr(name) }?;
        Ok(Box::pin(async move {
            let h = sandbox_record(&name).await.map_err(FfiError::from)?;
            h.request_kill().await.map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_handle_request_drain(
    cancel_id: u64,
    name: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let name = unsafe { cstr(name) }?;
        Ok(Box::pin(async move {
            let h = sandbox_record(&name).await.map_err(FfiError::from)?;
            h.request_drain().await.map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_handle_wait_until_stopped(
    cancel_id: u64,
    name: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let name = unsafe { cstr(name) }?;
        Ok(Box::pin(async move {
            let h = sandbox_record(&name).await.map_err(FfiError::from)?;
            let result = h.wait_until_stopped().await.map_err(FfiError::from)?;
            Ok(sandbox_stop_result_json(result))
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_handle_ping(
    cancel_id: u64,
    name: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let name = unsafe { cstr(name) }?;
        Ok(Box::pin(async move {
            let h = sandbox_record(&name).await.map_err(FfiError::from)?;
            let result = h.ping().await.map_err(FfiError::from)?;
            Ok(sandbox_ping_result_json(result))
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_handle_touch(
    cancel_id: u64,
    name: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let name = unsafe { cstr(name) }?;
        Ok(Box::pin(async move {
            let h = sandbox_record(&name).await.map_err(FfiError::from)?;
            let result = h.touch().await.map_err(FfiError::from)?;
            Ok(sandbox_touch_result_json(result))
        }))
    })
}

/// Plan or apply a sandbox modification by name.
/// Input: `{"patch":{...},"policy":"no_restart|next_start|restart","dry_run":bool}`
/// Output: the serialized `SandboxModificationPlan`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_handle_modify(
    cancel_id: u64,
    name: *const c_char,
    opts_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let name = unsafe { cstr(name) }?;
        let opts = parse_sandbox_modify_opts(&unsafe { cstr(opts_json) }?)?;
        let policy = parse_modify_policy(opts.policy.as_deref())?;
        Ok(Box::pin(async move {
            let h = sandbox_record(&name).await.map_err(FfiError::from)?;
            let builder = configure_modify(h.modify(), opts.patch, policy);
            run_modify(builder, opts.dry_run).await
        }))
    })
}

/// Explicit compaction. A nonzero handle retains its backend; zero resolves the supplied name.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_compact(
    cancel_id: u64,
    handle: Handle,
    name: *const c_char,
    opts_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Options {
        layers: Option<usize>,
        #[serde(default)]
        dry_run: bool,
        disk: Option<String>,
        #[serde(default)]
        root_disk_only: bool,
    }
    run_c(cancel_id, buf, buf_len, || {
        let name = unsafe { cstr(name) }?;
        let opts: Options =
            serde_json::from_str(&unsafe { cstr(opts_json) }?).map_err(|error| {
                FfiError::invalid_argument(format!("invalid compaction options: {error}"))
            })?;
        let sandbox = if handle == 0 {
            None
        } else {
            Some(get(handle)?)
        };
        Ok(Box::pin(async move {
            let mut builder = if let Some(sandbox) = sandbox {
                sandbox.compact()
            } else {
                sandbox_record(&name)
                    .await
                    .map_err(FfiError::from)?
                    .compact()
            };
            if let Some(layers) = opts.layers {
                builder = builder.layers(layers);
            }
            if let Some(disk) = opts.disk {
                builder = builder.disk(disk);
            }
            if opts.root_disk_only {
                builder = builder.root_disk_only();
            }
            let result = if opts.dry_run {
                builder.dry_run().await
            } else {
                builder.apply().await
            }
            .map_err(FfiError::from)?;
            Ok(serde_json::to_value(result)
                .map_err(|error| FfiError::invalid_argument(error.to_string()))?
                .to_string())
        }))
    })
}

// ---------------------------------------------------------------------------
// Sandbox — close
//
// Drop the Rust-side Sandbox for this handle. This releases connections and,
// if this handle owned the lifecycle, stops the VM. After this call the
// handle is invalid and any further FFI call with it returns `invalid_handle`.
// Output: {"ok":true}
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_close(
    cancel_id: u64,
    handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    cancel_unregister(cancel_id);
    run(buf, buf_len, || {
        let sb = remove(handle)?.ok_or_else(|| FfiError::invalid_handle(handle))?;
        drop(sb);
        Ok(r#"{"ok":true}"#.into())
    })
}

// ---------------------------------------------------------------------------
// Sandbox — detach
//
// Disarm automatic cleanup without consuming the registered resource. Admitted
// operations and future calls keep using the same sandbox and ownership group.
// Output: {"ok":true}
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_detach(
    cancel_id: u64,
    handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        Ok(Box::pin(async move {
            sb.detach().await.map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

// ---------------------------------------------------------------------------
// Sandbox — stop (graceful) and stop_and_wait
// ---------------------------------------------------------------------------

/// Read structured filesystem warnings retained by relaxed full restore.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_restore_warnings(
    cancel_id: u64,
    handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sandbox = get(handle)?;
        Ok(Box::pin(async move {
            let warnings = sandbox.restore_warnings().await.map_err(FfiError::from)?;
            serde_json::to_string(&warnings).map_err(|error| FfiError::internal(error.to_string()))
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_stop(
    cancel_id: u64,
    handle: Handle,
    timeout_ms: u64,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        Ok(Box::pin(async move {
            sb.stop_with_timeout(Duration::from_millis(timeout_ms))
                .await
                .map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

/// Wait for graceful shutdown without forced termination. An absent timeout is unbounded.
/// This distinct symbol also gates the revised stop semantics for older native libraries.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_stop_gracefully(
    cancel_id: u64,
    handle: Handle,
    has_timeout: u8,
    timeout_ms: u64,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let timeout = graceful_stop_timeout(has_timeout, timeout_ms)?;
        let sb = get(handle)?;
        Ok(Box::pin(async move {
            match timeout {
                Some(timeout) => sb.stop_with_timeout(timeout).await,
                None => sb.stop().await,
            }
            .map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

fn graceful_stop_timeout(has_timeout: u8, timeout_ms: u64) -> Result<Option<Duration>, FfiError> {
    match has_timeout {
        0 => Ok(None),
        1 => Ok(Some(Duration::from_millis(timeout_ms))),
        _ => Err(FfiError::invalid_argument("has_timeout must be 0 or 1")),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_pause(
    cancel_id: u64,
    handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        Ok(Box::pin(async move {
            sb.pause().await.map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

/// Pause with an explicit flush policy. Its presence also advertises policy-aware JSON APIs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_pause_with_guest_flush(
    cancel_id: u64,
    handle: Handle,
    source: *const c_char,
    expected_id: *const c_char,
    policy: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let source = unsafe { cstr(source) }?;
        let expected_id = unsafe { cstr(expected_id) }?;
        let policy = unsafe { cstr(policy) }?
            .parse::<microsandbox::snapshot::GuestFlush>()
            .map_err(FfiError::invalid_argument)?;
        let live = if handle == 0 {
            None
        } else {
            Some(get(handle)?)
        };
        Ok(Box::pin(async move {
            if let Some(live) = live {
                live.pause_with_guest_flush(policy)
                    .await
                    .map_err(FfiError::from)?;
            } else {
                identified_sandbox_handle(&source, &expected_id)
                    .await?
                    .pause_with_guest_flush(policy)
                    .await
                    .map_err(FfiError::from)?;
            }
            Ok("null".to_string())
        }))
    })
}

/// Branch by live handle, or by persisted name when handle is zero.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_branch(
    cancel_id: u64,
    handle: Handle,
    source: *const c_char,
    child: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    unsafe {
        msb_sandbox_branch_with_options(cancel_id, handle, source, child, false, buf, buf_len)
    }
}

/// Capture once for a JSON request containing child names and return named outcomes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_branch_many(
    cancel_id: u64,
    handle: Handle,
    source: *const c_char,
    names: *const c_char,
    record_integrity: bool,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let request: BranchManyRequest = serde_json::from_str(&unsafe { cstr(names) }?)
            .map_err(|e| FfiError::invalid_argument(e.to_string()))?;
        let source = unsafe { cstr(source) }?;
        let live = if handle == 0 {
            None
        } else {
            Some(get(handle)?)
        };
        Ok(Box::pin(async move {
            let mut builder = if let Some(live) = live {
                live.fork_many(request.names)
            } else {
                let source = sandbox_record(&source).await.map_err(FfiError::from)?;
                if let Some(expected) = request.source_identity.filter(|id| !id.is_empty())
                    && source.id().as_str() != expected
                {
                    return Err(FfiError::from(MicrosandboxError::SandboxReplaced {
                        name: source.name().to_string(),
                        expected,
                        actual: source.id().to_string(),
                    }));
                }
                source.fork_many(request.names)
            };
            builder = builder.guest_flush(request.guest_flush);
            if record_integrity {
                builder = builder.record_integrity();
            }
            for (guest, spec) in &request.volumes {
                let mount = volume_mount(guest, spec)?;
                builder = builder.volume(guest, |_| mount);
            }
            let outcomes = builder.fork().await.map_err(FfiError::from)?;
            let mut rows = Vec::with_capacity(outcomes.len());
            for outcome in outcomes {
                let row = match outcome.result {
                    Ok(child) => {
                        let kind = child.context_kind().as_str();
                        let id = child.id().to_string();
                        match register(child) {
                            Ok(handle) => {
                                serde_json::json!({"name": outcome.name, "id": id, "handle": handle, "backend_kind": kind})
                            }
                            Err(error) => {
                                serde_json::json!({"name": outcome.name, "error": {"kind": error.kind, "message": error.message}})
                            }
                        }
                    }
                    Err(error) => {
                        let error = FfiError::from(error);
                        serde_json::json!({"name": outcome.name, "error": {"kind": error.kind, "message": error.message}})
                    }
                };
                rows.push(row);
            }
            Ok(serde_json::json!({"outcomes": rows}).to_string())
        }))
    })
}

/// Branch with explicit disk content integrity, retaining the original branch ABI.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_branch_with_options(
    cancel_id: u64,
    handle: Handle,
    source: *const c_char,
    child: *const c_char,
    record_integrity: bool,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let child = unsafe { cstr(child) }?;
        let source = unsafe { cstr(source) }?;
        let live = if handle == 0 {
            None
        } else {
            Some(get(handle)?)
        };
        Ok(Box::pin(async move {
            let mut builder = if let Some(live) = live {
                live.fork(child)
            } else {
                sandbox_record(&source)
                    .await
                    .map_err(FfiError::from)?
                    .fork(child)
            };
            if record_integrity {
                builder = builder.record_integrity();
            }
            let sb = builder.fork().await.map_err(FfiError::from)?;
            let backend_kind = sb.context_kind().as_str();
            let handle = register(sb)?;
            Ok(serde_json::json!({ "handle": handle, "backend_kind": backend_kind }).to_string())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_resume(
    cancel_id: u64,
    handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        Ok(Box::pin(async move {
            sb.resume().await.map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_request_stop(
    cancel_id: u64,
    handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        Ok(Box::pin(async move {
            sb.request_stop().await.map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

/// Stop and wait for full shutdown. Returns `{"exit_code": <int|null>}`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_stop_and_wait(
    cancel_id: u64,
    handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        Ok(Box::pin(async move {
            let status = sb.stop_and_wait().await.map_err(FfiError::from)?;
            let code = status
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "null".into());
            Ok(format!(r#"{{"exit_code":{code}}}"#))
        }))
    })
}

/// Kill the sandbox immediately (SIGKILL on the VM process).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_kill(
    cancel_id: u64,
    handle: Handle,
    timeout_ms: u64,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        Ok(Box::pin(async move {
            sb.kill_with_timeout(Duration::from_millis(timeout_ms))
                .await
                .map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_request_kill(
    cancel_id: u64,
    handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        Ok(Box::pin(async move {
            sb.request_kill().await.map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

// ---------------------------------------------------------------------------
// Sandbox — drain, wait, owns_lifecycle
// ---------------------------------------------------------------------------

/// Trigger graceful drain (SIGUSR1). Returns `{"ok":true}`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_drain(
    cancel_id: u64,
    handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        Ok(Box::pin(async move {
            sb.drain().await.map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_request_drain(
    cancel_id: u64,
    handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        Ok(Box::pin(async move {
            sb.request_drain().await.map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

/// Wait for the sandbox process to exit. Returns `{"exit_code": <int|null>}`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_wait(
    cancel_id: u64,
    handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        Ok(Box::pin(async move {
            let status = sb.wait().await.map_err(FfiError::from)?;
            let code = status
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "null".into());
            Ok(format!(r#"{{"exit_code":{code}}}"#))
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_wait_until_stopped(
    cancel_id: u64,
    handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        Ok(Box::pin(async move {
            let result = sb.wait_until_stopped().await.map_err(FfiError::from)?;
            Ok(sandbox_stop_result_json(result))
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_ping(
    cancel_id: u64,
    handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        Ok(Box::pin(async move {
            let result = sb.ping().await.map_err(FfiError::from)?;
            Ok(sandbox_ping_result_json(result))
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_touch(
    cancel_id: u64,
    handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        Ok(Box::pin(async move {
            let result = sb.touch().await.map_err(FfiError::from)?;
            Ok(sandbox_touch_result_json(result))
        }))
    })
}

/// Plan or apply a modification on a live sandbox handle.
/// Input: `{"patch":{...},"policy":"no_restart|next_start|restart","dry_run":bool}`
/// Output: the serialized `SandboxModificationPlan`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_modify(
    cancel_id: u64,
    handle: Handle,
    opts_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let opts = parse_sandbox_modify_opts(&unsafe { cstr(opts_json) }?)?;
        let policy = parse_modify_policy(opts.policy.as_deref())?;
        let sb = get(handle)?;
        Ok(Box::pin(async move {
            let builder = configure_modify(sb.modify(), opts.patch, policy);
            run_modify(builder, opts.dry_run).await
        }))
    })
}

/// Reports whether this handle owns the sandbox lifecycle (synchronous).
/// Returns `{"owns":true}` or `{"owns":false}`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_owns_lifecycle(
    handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run(buf, buf_len, || {
        let owns = registry()
            .read()
            .map(|r| {
                r.get(&handle)
                    .map(|sb| sb.owns_lifecycle())
                    .unwrap_or(false)
            })
            .unwrap_or(false);
        let json = if owns {
            r#"{"owns":true}"#
        } else {
            r#"{"owns":false}"#
        };
        Ok(json.into())
    })
}

// ---------------------------------------------------------------------------
// Sandbox — paginated list (by name; no handles are allocated here)
// Output: {"sandboxes":[...],"next_cursor":"..."}
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_list(
    cancel_id: u64,
    filter_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let filter_json = unsafe { cstr(filter_json) }?;
        let opts: SandboxListOpts = serde_json::from_str(&filter_json)
            .map_err(|e| FfiError::invalid_argument(format!("invalid list filter JSON: {e}")))?;

        Ok(Box::pin(async move {
            let context = microsandbox::context::configured_context();
            let query = resource::list_query(opts)?;
            let page = context.sandbox_ops().list(context.clone(), query).await?;
            let mut out = String::from("{\"sandboxes\":[");
            for (i, h) in page.sandboxes.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&sandbox_handle_json(h));
            }
            out.push_str("],\"next_cursor\":");
            out.push_str(
                &serde_json::to_string(&page.next_cursor)
                    .map_err(|e| FfiError::internal(e.to_string()))?,
            );
            out.push('}');
            Ok(out)
        }))
    })
}

/// Serialise a `SandboxRecord` into the public JSON shape, matching what
/// `msb_sandbox_lookup` returns for a single handle.
fn sandbox_handle_json(h: &microsandbox::sandbox::SandboxRecord) -> String {
    let name_json = serde_json::to_string(h.name()).unwrap_or_else(|_| "\"\"".into());
    let cfg_json = serde_json::to_string(h.config_json()).unwrap_or_else(|_| "\"\"".into());
    let created = match h.created_at() {
        Some(dt) => format!("{}", dt.timestamp()),
        None => "null".to_string(),
    };
    let updated = match h.updated_at() {
        Some(dt) => format!("{}", dt.timestamp()),
        None => "null".to_string(),
    };
    format!(
        r#"{{"id":"{id}","name":{name},"status":"{status}","config_json":{config},"created_at_unix":{created},"updated_at_unix":{updated},"backend_kind":"{backend_kind}"}}"#,
        id = h.id(),
        name = name_json,
        status = sandbox_status_str(h.status_snapshot()),
        config = cfg_json,
        backend_kind = h.context_kind().as_str(),
    )
}

fn parse_log_source(s: &str) -> Result<LogSource, FfiError> {
    match s {
        "stdout" => Ok(LogSource::Stdout),
        "stderr" => Ok(LogSource::Stderr),
        "output" => Ok(LogSource::Output),
        "system" => Ok(LogSource::System),
        other => Err(FfiError::invalid_argument(format!(
            "invalid log source: {other}"
        ))),
    }
}

fn log_source_str(source: LogSource) -> &'static str {
    match source {
        LogSource::Stdout => "stdout",
        LogSource::Stderr => "stderr",
        LogSource::Output => "output",
        LogSource::System => "system",
    }
}

fn parse_log_options(opts_json: *const c_char) -> Result<LogOptions, FfiError> {
    let raw = if opts_json.is_null() {
        "{}".to_string()
    } else {
        unsafe { cstr(opts_json) }?.to_string()
    };
    let opts: LogReadOpts = serde_json::from_str(&raw)
        .map_err(|e| FfiError::invalid_argument(format!("invalid log opts JSON: {e}")))?;
    let since = opts
        .since_ms
        .map(|ms| {
            chrono::DateTime::from_timestamp_millis(ms).ok_or_else(|| {
                FfiError::invalid_argument(format!("invalid since_ms timestamp: {ms}"))
            })
        })
        .transpose()?;
    let until = opts
        .until_ms
        .map(|ms| {
            chrono::DateTime::from_timestamp_millis(ms).ok_or_else(|| {
                FfiError::invalid_argument(format!("invalid until_ms timestamp: {ms}"))
            })
        })
        .transpose()?;
    let sources = opts
        .sources
        .iter()
        .map(|s| parse_log_source(s))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(LogOptions {
        tail: opts.tail,
        since,
        until,
        sources,
    })
}

fn parse_stream_options_json(opts_json: *const c_char) -> Result<LogStreamOpts, FfiError> {
    let raw = if opts_json.is_null() {
        "{}".to_string()
    } else {
        unsafe { cstr(opts_json) }?.to_string()
    };
    let opts: LogStreamOpts = serde_json::from_str(&raw)
        .map_err(|e| FfiError::invalid_argument(format!("invalid log stream opts JSON: {e}")))?;
    if opts.since_ms.is_some() && opts.from_cursor.is_some() {
        return Err(FfiError::invalid_argument(
            "since_ms and from_cursor are mutually exclusive",
        ));
    }
    Ok(opts)
}

fn parse_log_stream_options(
    opts_json: *const c_char,
) -> Result<microsandbox::logs::LogStreamOptions, FfiError> {
    use microsandbox::logs::{LogCursorParseError, LogStreamStart};

    let opts = parse_stream_options_json(opts_json)?;
    let start = if let Some(ms) = opts.since_ms {
        let ts = chrono::DateTime::from_timestamp_millis(ms).ok_or_else(|| {
            FfiError::invalid_argument(format!("invalid since_ms timestamp: {ms}"))
        })?;
        LogStreamStart::Since(ts)
    } else if let Some(token) = opts.from_cursor.as_deref() {
        let cursor = token.parse().map_err(|e: LogCursorParseError| {
            FfiError::invalid_argument(format!("invalid from_cursor: {e}"))
        })?;
        LogStreamStart::From(cursor)
    } else {
        LogStreamStart::Beginning
    };
    let until = opts.until()?;
    let sources = opts.log_sources()?;
    Ok(microsandbox::logs::LogStreamOptions {
        sources,
        start,
        until,
        follow: opts.follow,
    })
}

fn parse_event_stream_options(
    opts_json: *const c_char,
) -> Result<microsandbox::logs::EventStreamOptions, FfiError> {
    use microsandbox::logs::{EventCursorParseError, EventStreamOptions, EventStreamStart};

    let opts: EventStreamOpts = if opts_json.is_null() {
        EventStreamOpts::default()
    } else {
        let raw = unsafe { cstr(opts_json) }?;
        serde_json::from_str(&raw).map_err(|error| {
            FfiError::invalid_argument(format!("invalid event stream options: {error}"))
        })?
    };
    if opts.since_ms.is_some() && opts.from_cursor.is_some() {
        return Err(FfiError::invalid_argument(
            "since_ms and from_cursor are mutually exclusive",
        ));
    }
    let start = if let Some(ms) = opts.since_ms {
        EventStreamStart::Since(chrono::DateTime::from_timestamp_millis(ms).ok_or_else(|| {
            FfiError::invalid_argument(format!("invalid since_ms timestamp: {ms}"))
        })?)
    } else if let Some(cursor) = opts.from_cursor.as_deref() {
        EventStreamStart::From(cursor.parse().map_err(|error: EventCursorParseError| {
            FfiError::invalid_argument(format!("invalid from_cursor: {error}"))
        })?)
    } else {
        EventStreamStart::Beginning
    };
    let until = opts
        .until_ms
        .map(|ms| {
            chrono::DateTime::from_timestamp_millis(ms).ok_or_else(|| {
                FfiError::invalid_argument(format!("invalid until_ms timestamp: {ms}"))
            })
        })
        .transpose()?;
    Ok(EventStreamOptions::new(start, until, opts.follow).categories(opts.categories))
}

fn log_entry_json(entry: microsandbox::logs::LogEntry) -> serde_json::Value {
    serde_json::json!({
        "source": log_source_str(entry.source),
        "session_id": entry.session_id,
        "timestamp_ms": entry.timestamp.timestamp_millis(),
        "data_b64": base64::engine::general_purpose::STANDARD.encode(entry.data),
        "cursor": entry.cursor.to_string(),
    })
}

fn log_entries_json(entries: Vec<microsandbox::logs::LogEntry>) -> Result<String, FfiError> {
    let out: Vec<serde_json::Value> = entries.into_iter().map(log_entry_json).collect();
    serde_json::to_string(&out).map_err(|e| FfiError::internal(format!("serialise logs: {e}")))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_logs(
    cancel_id: u64,
    handle: Handle,
    opts_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let opts = parse_log_options(opts_json)?;
        Ok(Box::pin(async move {
            let sb = get(handle)?;
            let entries = sb.logs(&opts).await.map_err(FfiError::from)?;
            log_entries_json(entries)
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_handle_logs(
    cancel_id: u64,
    name: *const c_char,
    opts_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let name = unsafe { cstr(name) }?.to_owned();
        let opts = parse_log_options(opts_json)?;
        Ok(Box::pin(async move {
            let handle = sandbox_record(&name).await.map_err(FfiError::from)?;
            let entries = handle.logs(&opts).await.map_err(FfiError::from)?;
            log_entries_json(entries)
        }))
    })
}

// ---------------------------------------------------------------------------
// Sandbox — remove (by name; persisted state)
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_remove(
    cancel_id: u64,
    name: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let name = unsafe { cstr(name) }?;
        Ok(Box::pin(async move {
            Sandbox::remove(&name).await.map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

// ---------------------------------------------------------------------------
// Sandbox — SSH
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize, Default)]
struct SshClientOpts {
    user: Option<String>,
    term: Option<String>,
    sftp: Option<bool>,
    inactivity_timeout_secs: Option<u64>,
}

#[derive(serde::Deserialize, Default)]
struct SshServerOpts {
    host_key_path: Option<PathBuf>,
    authorized_keys_path: Option<PathBuf>,
    user: Option<String>,
    sftp: Option<bool>,
    inactivity_timeout_secs: Option<u64>,
}

#[derive(serde::Deserialize, Default)]
struct SshExecOpts {
    tty: Option<bool>,
}

#[derive(serde::Deserialize, Default)]
struct SshAttachOpts {
    term: Option<String>,
    detach_keys: Option<String>,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_ssh_connect(
    cancel_id: u64,
    handle: Handle,
    opts_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        let opts_raw = unsafe { cstr(opts_json) }?;
        let opts: SshClientOpts = serde_json::from_str(&opts_raw)
            .map_err(|e| FfiError::invalid_argument(format!("invalid SSH client opts: {e}")))?;
        Ok(Box::pin(async move {
            let client = sb
                .ssh()
                .connect_with(|builder| {
                    let mut builder = builder;
                    if let Some(user) = opts.user {
                        builder = builder.user(user);
                    }
                    if let Some(term) = opts.term {
                        builder = builder.term(term);
                    }
                    if let Some(sftp) = opts.sftp {
                        builder = builder.sftp(sftp);
                    }
                    if let Some(timeout_secs) = opts.inactivity_timeout_secs {
                        builder = builder.inactivity_timeout(Duration::from_secs(timeout_secs));
                    }
                    builder
                })
                .await
                .map_err(FfiError::from)?;
            let client_handle = register_ssh_client(client)?;
            Ok(serde_json::json!({
                "client_handle": client_handle,
            })
            .to_string())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_ssh_server(
    cancel_id: u64,
    handle: Handle,
    opts_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        let opts_raw = unsafe { cstr(opts_json) }?;
        let opts: SshServerOpts = serde_json::from_str(&opts_raw)
            .map_err(|e| FfiError::invalid_argument(format!("invalid SSH server opts: {e}")))?;
        Ok(Box::pin(async move {
            let server = sb
                .ssh()
                .server_with(|builder| {
                    let mut builder = builder;
                    if let Some(path) = opts.host_key_path {
                        builder = builder.host_key_path(path);
                    }
                    if let Some(path) = opts.authorized_keys_path {
                        builder = builder.authorized_keys_path(path);
                    }
                    if let Some(user) = opts.user {
                        builder = builder.user(user);
                    }
                    if let Some(sftp) = opts.sftp {
                        builder = builder.sftp(sftp);
                    }
                    if let Some(timeout_secs) = opts.inactivity_timeout_secs {
                        builder = builder.inactivity_timeout(Duration::from_secs(timeout_secs));
                    }
                    builder
                })
                .await
                .map_err(FfiError::from)?;
            let server_handle = register_ssh_server(server)?;
            Ok(serde_json::json!({
                "server_handle": server_handle,
            })
            .to_string())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ssh_server_close(
    cancel_id: u64,
    server_handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let entry = remove_ssh_server(server_handle)?;
        Ok(Box::pin(async move {
            entry
                .lock()
                .await
                .take()
                .ok_or_else(|| FfiError::invalid_handle(server_handle))?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ssh_server_serve_stdio(
    cancel_id: u64,
    server_handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let entry = get_ssh_server(server_handle)?;
        Ok(Box::pin(async move {
            let server = {
                let guard = entry.lock().await;
                guard
                    .as_ref()
                    .ok_or_else(|| FfiError::invalid_handle(server_handle))?
                    .clone()
            };
            server
                .serve(SshStdioStream::new())
                .await
                .map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ssh_server_serve_connection(
    cancel_id: u64,
    server_handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    unsafe { msb_ssh_server_serve_stdio(cancel_id, server_handle, buf, buf_len) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ssh_client_exec(
    cancel_id: u64,
    client_handle: Handle,
    command: *const c_char,
    opts_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let client = get_ssh_client(client_handle)?;
        let command = unsafe { cstr(command) }?;
        let opts_raw = unsafe { cstr(opts_json) }?;
        let opts: SshExecOpts = serde_json::from_str(&opts_raw)
            .map_err(|e| FfiError::invalid_argument(format!("invalid SSH exec opts: {e}")))?;
        Ok(Box::pin(async move {
            let guard = client.lock().await;
            let client = guard
                .as_ref()
                .ok_or_else(|| FfiError::invalid_handle(client_handle))?;
            let output = client
                .exec_with(command, |builder| {
                    let mut builder = builder;
                    if let Some(tty) = opts.tty {
                        builder = builder.tty(tty);
                    }
                    builder
                })
                .await
                .map_err(FfiError::from)?;
            Ok(serde_json::json!({
                "status": output.status,
                "stdout": base64::engine::general_purpose::STANDARD.encode(output.stdout.as_ref()),
                "stderr": base64::engine::general_purpose::STANDARD.encode(output.stderr.as_ref()),
            })
            .to_string())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ssh_client_attach(
    cancel_id: u64,
    client_handle: Handle,
    opts_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let client = get_ssh_client(client_handle)?;
        let opts_raw = unsafe { cstr(opts_json) }?;
        let opts: SshAttachOpts = serde_json::from_str(&opts_raw)
            .map_err(|e| FfiError::invalid_argument(format!("invalid SSH attach opts: {e}")))?;
        Ok(Box::pin(async move {
            let guard = client.lock().await;
            let client = guard
                .as_ref()
                .ok_or_else(|| FfiError::invalid_handle(client_handle))?;
            let status = client
                .attach_with(|builder| {
                    let mut builder = builder;
                    if let Some(term) = opts.term {
                        builder = builder.term(term);
                    }
                    if let Some(detach_keys) = opts.detach_keys {
                        builder = builder.detach_keys(detach_keys);
                    }
                    builder
                })
                .await
                .map_err(FfiError::from)?;
            Ok(serde_json::json!({
                "status": status,
            })
            .to_string())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ssh_client_close(
    cancel_id: u64,
    client_handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let entry = remove_ssh_client(client_handle)?;
        Ok(Box::pin(async move {
            let client = entry
                .lock()
                .await
                .take()
                .ok_or_else(|| FfiError::invalid_handle(client_handle))?;
            client.close().await.map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ssh_client_sftp(
    cancel_id: u64,
    client_handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let client = get_ssh_client(client_handle)?;
        Ok(Box::pin(async move {
            let guard = client.lock().await;
            let client = guard
                .as_ref()
                .ok_or_else(|| FfiError::invalid_handle(client_handle))?;
            let sftp = client.sftp().await.map_err(FfiError::from)?;
            let sftp_handle = register_sftp_client(sftp)?;
            Ok(serde_json::json!({
                "sftp_handle": sftp_handle,
            })
            .to_string())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sftp_read(
    cancel_id: u64,
    sftp_handle: Handle,
    path: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sftp = get_sftp_client(sftp_handle)?;
        let path = unsafe { cstr(path) }?;
        Ok(Box::pin(async move {
            let guard = sftp.lock().await;
            let sftp = guard
                .as_ref()
                .ok_or_else(|| FfiError::invalid_handle(sftp_handle))?;
            let data = sftp
                .read(path)
                .await
                .map_err(|e| FfiError::internal(format!("SFTP read: {e}")))?;
            Ok(serde_json::json!({
                "data": base64::engine::general_purpose::STANDARD.encode(data),
            })
            .to_string())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sftp_write(
    cancel_id: u64,
    sftp_handle: Handle,
    path: *const c_char,
    data_b64: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sftp = get_sftp_client(sftp_handle)?;
        let path = unsafe { cstr(path) }?;
        let data_b64 = unsafe { cstr(data_b64) }?;
        let data = base64::engine::general_purpose::STANDARD
            .decode(data_b64.as_bytes())
            .map_err(|e| FfiError::invalid_argument(format!("invalid base64 data: {e}")))?;
        Ok(Box::pin(async move {
            let guard = sftp.lock().await;
            let sftp = guard
                .as_ref()
                .ok_or_else(|| FfiError::invalid_handle(sftp_handle))?;
            let mut file = sftp
                .create(path)
                .await
                .map_err(|e| FfiError::internal(format!("SFTP create: {e}")))?;
            file.write_all(&data)
                .await
                .map_err(|e| FfiError::internal(format!("SFTP write: {e}")))?;
            file.shutdown()
                .await
                .map_err(|e| FfiError::internal(format!("SFTP close file: {e}")))?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sftp_mkdir(
    cancel_id: u64,
    sftp_handle: Handle,
    path: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sftp = get_sftp_client(sftp_handle)?;
        let path = unsafe { cstr(path) }?;
        Ok(Box::pin(async move {
            let guard = sftp.lock().await;
            let sftp = guard
                .as_ref()
                .ok_or_else(|| FfiError::invalid_handle(sftp_handle))?;
            sftp.create_dir(path)
                .await
                .map_err(|e| FfiError::internal(format!("SFTP mkdir: {e}")))?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sftp_remove_file(
    cancel_id: u64,
    sftp_handle: Handle,
    path: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sftp = get_sftp_client(sftp_handle)?;
        let path = unsafe { cstr(path) }?;
        Ok(Box::pin(async move {
            let guard = sftp.lock().await;
            let sftp = guard
                .as_ref()
                .ok_or_else(|| FfiError::invalid_handle(sftp_handle))?;
            sftp.remove_file(path)
                .await
                .map_err(|e| FfiError::internal(format!("SFTP remove file: {e}")))?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sftp_remove_dir(
    cancel_id: u64,
    sftp_handle: Handle,
    path: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sftp = get_sftp_client(sftp_handle)?;
        let path = unsafe { cstr(path) }?;
        Ok(Box::pin(async move {
            let guard = sftp.lock().await;
            let sftp = guard
                .as_ref()
                .ok_or_else(|| FfiError::invalid_handle(sftp_handle))?;
            sftp.remove_dir(path)
                .await
                .map_err(|e| FfiError::internal(format!("SFTP remove dir: {e}")))?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sftp_rename(
    cancel_id: u64,
    sftp_handle: Handle,
    old_path: *const c_char,
    new_path: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sftp = get_sftp_client(sftp_handle)?;
        let old_path = unsafe { cstr(old_path) }?;
        let new_path = unsafe { cstr(new_path) }?;
        Ok(Box::pin(async move {
            let guard = sftp.lock().await;
            let sftp = guard
                .as_ref()
                .ok_or_else(|| FfiError::invalid_handle(sftp_handle))?;
            sftp.rename(old_path, new_path)
                .await
                .map_err(|e| FfiError::internal(format!("SFTP rename: {e}")))?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sftp_real_path(
    cancel_id: u64,
    sftp_handle: Handle,
    path: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sftp = get_sftp_client(sftp_handle)?;
        let path = unsafe { cstr(path) }?;
        Ok(Box::pin(async move {
            let guard = sftp.lock().await;
            let sftp = guard
                .as_ref()
                .ok_or_else(|| FfiError::invalid_handle(sftp_handle))?;
            let path = sftp
                .canonicalize(path)
                .await
                .map_err(|e| FfiError::internal(format!("SFTP realpath: {e}")))?;
            Ok(serde_json::json!({ "path": path }).to_string())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sftp_read_link(
    cancel_id: u64,
    sftp_handle: Handle,
    path: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sftp = get_sftp_client(sftp_handle)?;
        let path = unsafe { cstr(path) }?;
        Ok(Box::pin(async move {
            let guard = sftp.lock().await;
            let sftp = guard
                .as_ref()
                .ok_or_else(|| FfiError::invalid_handle(sftp_handle))?;
            let target = sftp
                .read_link(path)
                .await
                .map_err(|e| FfiError::internal(format!("SFTP readlink: {e}")))?;
            Ok(serde_json::json!({ "target": target }).to_string())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sftp_symlink(
    cancel_id: u64,
    sftp_handle: Handle,
    target: *const c_char,
    link_path: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sftp = get_sftp_client(sftp_handle)?;
        let target = unsafe { cstr(target) }?;
        let link_path = unsafe { cstr(link_path) }?;
        Ok(Box::pin(async move {
            let guard = sftp.lock().await;
            let sftp = guard
                .as_ref()
                .ok_or_else(|| FfiError::invalid_handle(sftp_handle))?;
            sftp.symlink(target, link_path)
                .await
                .map_err(|e| FfiError::internal(format!("SFTP symlink: {e}")))?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sftp_close(
    cancel_id: u64,
    sftp_handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let entry = remove_sftp_client(sftp_handle)?;
        Ok(Box::pin(async move {
            let sftp = entry
                .lock()
                .await
                .take()
                .ok_or_else(|| FfiError::invalid_handle(sftp_handle))?;
            sftp.close()
                .await
                .map_err(|e| FfiError::internal(format!("SFTP close: {e}")))?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

// ---------------------------------------------------------------------------
// Sandbox — exec (blocking, collected output)
//
// exec_opts_json: {"args":[...],"cwd":"...","timeout_secs":<int>}
// Output: {"stdout":"...","stderr":"...","exit_code":<int|null>}
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_exec(
    cancel_id: u64,
    handle: Handle,
    cmd: *const c_char,
    exec_opts_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        let cmd = unsafe { cstr(cmd) }?;
        let opts_raw = unsafe { cstr(exec_opts_json) }?;
        let mut opts: ExecOpts = serde_json::from_str(&opts_raw)
            .map_err(|e| FfiError::invalid_argument(format!("invalid exec opts: {e}")))?;
        let rlimits = decode_go_rlimits(std::mem::take(&mut opts.rlimits))?;
        let stdin_bytes = decode_exec_stdin(&opts)?;
        Ok(Box::pin(async move {
            let output = sb
                .exec_with(&cmd, |builder| {
                    configure_exec_options(builder, opts, stdin_bytes, rlimits)
                })
                .await
                .map_err(FfiError::from)?;

            Ok(exec_adapter::collected_output_json(&output))
        }))
    })
}

/// Execute the sandbox's effective OCI entrypoint and CMD with collected output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_exec_default(
    cancel_id: u64,
    handle: Handle,
    exec_opts_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        let opts_raw = unsafe { cstr(exec_opts_json) }?;
        let mut opts: ExecOpts = serde_json::from_str(&opts_raw)
            .map_err(|e| FfiError::invalid_argument(format!("invalid exec opts: {e}")))?;
        let rlimits = decode_go_rlimits(std::mem::take(&mut opts.rlimits))?;
        let stdin_bytes = decode_exec_stdin(&opts)?;
        Ok(Box::pin(async move {
            let output = sb
                .exec_default_with(|builder| {
                    configure_exec_options(builder, opts, stdin_bytes, rlimits)
                })
                .await
                .map_err(FfiError::from)?;

            Ok(exec_adapter::collected_output_json(&output))
        }))
    })
}

// ---------------------------------------------------------------------------
// Sandbox — metrics
// Output: {cpu_percent,memory_bytes,memory_limit_bytes,disk_*,net_*,uptime_secs}
// ---------------------------------------------------------------------------

fn metrics_json(m: &microsandbox::sandbox::SandboxMetrics) -> serde_json::Value {
    serde_json::json!({
        "cpu_percent": m.cpu_percent,
        "vcpu_time_ns": m.vcpu_time_ns,
        "memory_bytes": m.memory_bytes,
        "memory_available_bytes": m.memory_available_bytes,
        "memory_host_resident_bytes": m.memory_host_resident_bytes,
        "memory_limit_bytes": m.memory_limit_bytes,
        "disk_read_bytes": m.disk_read_bytes,
        "disk_write_bytes": m.disk_write_bytes,
        "net_rx_bytes": m.net_rx_bytes,
        "net_tx_bytes": m.net_tx_bytes,
        "upper_used_bytes": m.upper_used_bytes,
        "upper_free_bytes": m.upper_free_bytes,
        "upper_host_allocated_bytes": m.upper_host_allocated_bytes,
        "uptime_secs": m.uptime.as_secs(),
        "timestamp_unix_ms": m.timestamp.timestamp_millis(),
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_metrics(
    cancel_id: u64,
    handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        Ok(Box::pin(async move {
            let m = sb.metrics().await.map_err(FfiError::from)?;
            Ok(metrics_json(&m).to_string())
        }))
    })
}

// ---------------------------------------------------------------------------
// Filesystem
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_fs_read(
    cancel_id: u64,
    handle: Handle,
    path: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        let path = unsafe { cstr(path) }?;
        Ok(Box::pin(async move {
            let bytes = sb.fs().read(&path).await.map_err(FfiError::from)?;
            let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
            Ok(format!(r#"{{"data":"{b64}"}}"#))
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_fs_write(
    cancel_id: u64,
    handle: Handle,
    path: *const c_char,
    data_b64: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        let path = unsafe { cstr(path) }?;
        let data_b64 = unsafe { cstr(data_b64) }?;
        let data = base64::engine::general_purpose::STANDARD
            .decode(data_b64.as_bytes())
            .map_err(|e| FfiError::invalid_argument(format!("base64 decode: {e}")))?;
        Ok(Box::pin(async move {
            sb.fs().write(&path, data).await.map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_fs_list(
    cancel_id: u64,
    handle: Handle,
    path: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        let path = unsafe { cstr(path) }?;
        Ok(Box::pin(async move {
            let entries = sb.fs().list(&path).await.map_err(FfiError::from)?;
            let out: Vec<_> = entries.iter().map(fs_entry_json).collect();
            Ok(serde_json::to_string(&out).unwrap_or_else(|_| "[]".into()))
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_fs_stat(
    cancel_id: u64,
    handle: Handle,
    path: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        let path = unsafe { cstr(path) }?;
        Ok(Box::pin(async move {
            let m = sb.fs().stat(&path).await.map_err(FfiError::from)?;
            Ok(fs_metadata_json(&m).to_string())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_fs_copy_from_host(
    cancel_id: u64,
    handle: Handle,
    host_path: *const c_char,
    guest_path: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        let host_path = unsafe { cstr(host_path) }?;
        let guest_path = unsafe { cstr(guest_path) }?;
        Ok(Box::pin(async move {
            sb.fs()
                .copy_from_host(&host_path, &guest_path)
                .await
                .map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_fs_copy_to_host(
    cancel_id: u64,
    handle: Handle,
    guest_path: *const c_char,
    host_path: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        let guest_path = unsafe { cstr(guest_path) }?;
        let host_path = unsafe { cstr(host_path) }?;
        Ok(Box::pin(async move {
            sb.fs()
                .copy_to_host(&guest_path, &host_path)
                .await
                .map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_fs_mkdir(
    cancel_id: u64,
    handle: Handle,
    path: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        let path = unsafe { cstr(path) }?;
        Ok(Box::pin(async move {
            sb.fs().mkdir(&path).await.map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_fs_remove(
    cancel_id: u64,
    handle: Handle,
    path: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        let path = unsafe { cstr(path) }?;
        Ok(Box::pin(async move {
            sb.fs().remove(&path).await.map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_fs_remove_dir(
    cancel_id: u64,
    handle: Handle,
    path: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        let path = unsafe { cstr(path) }?;
        Ok(Box::pin(async move {
            sb.fs().remove_dir(&path).await.map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_fs_copy(
    cancel_id: u64,
    handle: Handle,
    src: *const c_char,
    dst: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        let src = unsafe { cstr(src) }?;
        let dst = unsafe { cstr(dst) }?;
        Ok(Box::pin(async move {
            sb.fs().copy(&src, &dst).await.map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_fs_rename(
    cancel_id: u64,
    handle: Handle,
    src: *const c_char,
    dst: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        let src = unsafe { cstr(src) }?;
        let dst = unsafe { cstr(dst) }?;
        Ok(Box::pin(async move {
            sb.fs().rename(&src, &dst).await.map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_fs_exists(
    cancel_id: u64,
    handle: Handle,
    path: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        let path = unsafe { cstr(path) }?;
        Ok(Box::pin(async move {
            let exists = sb.fs().exists(&path).await.map_err(FfiError::from)?;
            Ok(format!(r#"{{"exists":{exists}}}"#))
        }))
    })
}

// ---------------------------------------------------------------------------
// Volumes — name-addressed; no handles.
// ---------------------------------------------------------------------------

/// Volume create options. `quota_mib == 0` means unlimited.
#[derive(serde::Deserialize, Default)]
struct VolumeCreateOpts {
    #[serde(default)]
    quota_mib: u32,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    size_mib: u32,
    /// Optional key-value labels.
    #[serde(default)]
    labels: HashMap<String, String>,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_volume_create(
    cancel_id: u64,
    name: *const c_char,
    opts_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let name = unsafe { cstr(name) }?;
        let opts: VolumeCreateOpts = if opts_json.is_null() {
            VolumeCreateOpts::default()
        } else {
            let s = unsafe { cstr(opts_json) }?;
            if s.is_empty() {
                VolumeCreateOpts::default()
            } else {
                serde_json::from_str(&s)
                    .map_err(|e| FfiError::invalid_argument(format!("invalid volume opts: {e}")))?
            }
        };
        Ok(Box::pin(async move {
            let mut b: VolumeBuilder = Volume::builder(&name);
            match parse_volume_kind(&opts.kind)? {
                VolumeKind::Directory => {
                    b = b.directory();
                }
                VolumeKind::Disk => {
                    b = b.disk();
                }
            }
            if opts.size_mib > 0 {
                b = b.size(opts.size_mib);
            }
            if opts.quota_mib > 0 {
                b = b.quota(opts.quota_mib);
            }
            for (k, v) in &opts.labels {
                b = b.label(k, v);
            }
            // Creation now supplies the full resource; a name lookup could observe a replacement.
            let volume = b.create().await.map_err(FfiError::from)?;
            Ok(volume_handle_json(&volume))
        }))
    })
}

/// Serialise a `Volume` into the public JSON shape.
fn volume_handle_json(vh: &Volume) -> String {
    let observation = vh.observation();
    // Use serde_json for the labels object so escaping is correct.
    let labels_map: HashMap<&str, &str> = observation
        .labels
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    // Best-effort: local handles carry their exact backend path; cloud
    // volumes don't expose a host-side directory.
    let path = vh
        .local_state()
        .map(|local| local.path.to_string_lossy().into_owned())
        .unwrap_or_default();
    let id = vh.remote_state().map(|cloud| cloud.id.as_str());
    serde_json::json!({
        "id": id,
        "name": vh.name(),
        "is_default": vh.is_default(),
        "path": path,
        "kind": vh.kind().as_str(),
        "quota_mib": observation.quota_mib,
        "used_bytes": observation.used_bytes.unwrap_or(0),
        "capacity_bytes": observation.capacity_bytes,
        "disk_format": vh.disk_format(),
        "disk_fstype": vh.disk_fstype(),
        "labels": labels_map,
        "created_at_unix": vh.created_at().map(|dt| dt.timestamp()),
    })
    .to_string()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_volume_remove(
    cancel_id: u64,
    name: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let name = unsafe { cstr(name) }?;
        Ok(Box::pin(async move {
            Volume::remove(&name).await.map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_volume_list(
    cancel_id: u64,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        Ok(Box::pin(async move {
            let handles = Volume::list().await.map_err(FfiError::from)?;
            let mut out = String::from("[");
            for (i, vh) in handles.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&volume_handle_json(vh));
            }
            out.push(']');
            Ok(out)
        }))
    })
}

// ---------------------------------------------------------------------------
// Metrics streaming
//
// msb_sandbox_metrics_stream  — start; returns a stream_handle u64
// msb_metrics_recv            — poll for the next snapshot (blocks up to interval)
// msb_metrics_close           — drop the stream
// ---------------------------------------------------------------------------

static NEXT_METRICS_HANDLE: AtomicU64 = AtomicU64::new(1);

// Metrics stream: the driver task runs in the Tokio runtime and sends results
// through an unbounded channel. The Go side calls msb_metrics_recv to receive
// the next snapshot, blocking until one arrives or the context is cancelled.
type MetricsItem = Result<microsandbox::sandbox::SandboxMetrics, microsandbox::MicrosandboxError>;
type MetricsStreamEntry =
    std::sync::Arc<tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<MetricsItem>>>;

fn metrics_registry() -> &'static RwLock<HashMap<Handle, MetricsStreamEntry>> {
    static REG: OnceLock<RwLock<HashMap<Handle, MetricsStreamEntry>>> = OnceLock::new();
    REG.get_or_init(|| RwLock::new(HashMap::new()))
}

fn register_metrics(
    rx: tokio::sync::mpsc::UnboundedReceiver<MetricsItem>,
) -> Result<Handle, FfiError> {
    let h = NEXT_METRICS_HANDLE.fetch_add(1, Ordering::Relaxed);
    metrics_registry()
        .write()
        .map_err(|_| FfiError::internal("metrics registry lock poisoned"))?
        .insert(h, std::sync::Arc::new(tokio::sync::Mutex::new(rx)));
    Ok(h)
}

fn get_metrics(handle: Handle) -> Result<MetricsStreamEntry, FfiError> {
    metrics_registry()
        .read()
        .map_err(|_| FfiError::internal("metrics registry lock poisoned"))?
        .get(&handle)
        .cloned()
        .ok_or_else(|| FfiError::invalid_handle(handle))
}

fn remove_metrics(handle: Handle) {
    let _ = metrics_registry().write().map(|mut r| r.remove(&handle));
}

/// Start a metrics stream. Returns `{"stream_handle":<u64>}`.
/// interval_ms: polling interval in milliseconds (0 → 1 ms minimum).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_metrics_stream(
    cancel_id: u64,
    handle: Handle,
    interval_ms: u64,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        Ok(Box::pin(async move {
            let interval = Duration::from_millis(if interval_ms == 0 { 1 } else { interval_ms });
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<MetricsItem>();
            // Spawn a task that drives the stream and forwards items to the channel.
            // The task stops naturally when the receiver is dropped (msb_metrics_close).
            tokio::spawn(async move {
                let mut stream = std::pin::pin!(sb.metrics_stream(interval));
                while let Some(item) = stream.next().await {
                    if tx.send(item).is_err() {
                        break; // receiver dropped
                    }
                }
            });
            let sh = register_metrics(rx)?;
            Ok(format!(r#"{{"stream_handle":{sh}}}"#))
        }))
    })
}

/// Poll for the next metrics snapshot. Blocks until the next interval fires.
/// Returns a JSON metrics object, or `{"done":true}` if the stream ended.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_metrics_recv(
    cancel_id: u64,
    stream_handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    let result: Result<(), FfiError> = (|| -> Result<(), FfiError> {
        let token = lookup_cancel_token(cancel_id)?;
        let entry = get_metrics(stream_handle)?;
        let mut recv = entry
            .try_lock()
            .map_err(|_| FfiError::internal("metrics stream mutex busy"))?;
        let json = rt().block_on(async {
            tokio::select! {
                item = recv.recv() => {
                    match item {
                        None => Ok(r#"{"done":true}"#.to_string()),
                        Some(Ok(m)) => Ok(metrics_json(&m).to_string()),
                        Some(Err(e)) => Err(FfiError::from(e)),
                    }
                }
                _ = token.cancelled() => Err(FfiError::new(error_kind::CANCELLED, "cancelled")),
            }
        })?;
        write_output(buf, buf_len, &json)
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

/// Close (drop) a metrics stream. The background driver task exits when the
/// channel receiver is dropped.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_metrics_close(
    stream_handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run(buf, buf_len, || {
        remove_metrics(stream_handle);
        Ok(r#"{"ok":true}"#.into())
    })
}

// ---------------------------------------------------------------------------
// Log streaming
//
// msb_sandbox_log_stream         — start; returns a stream_handle u64
// msb_sandbox_handle_log_stream  — start by name; same return shape
// msb_log_recv                   — block for next entry (or {"done":true})
// msb_log_close                  — drop the stream
// ---------------------------------------------------------------------------

static NEXT_LOG_STREAM_HANDLE: AtomicU64 = AtomicU64::new(1);

enum LogStreamRecord {
    Log(microsandbox::logs::LogEntry),
    Event(Box<microsandbox::logs::SandboxEvent>),
}

type LogStreamItem = Result<LogStreamRecord, microsandbox::MicrosandboxError>;

struct LogStreamEntry {
    receiver: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<LogStreamItem>>,
    closed: CancellationToken,
}

fn log_stream_registry() -> &'static RwLock<HashMap<Handle, Arc<LogStreamEntry>>> {
    static REG: OnceLock<RwLock<HashMap<Handle, Arc<LogStreamEntry>>>> = OnceLock::new();
    REG.get_or_init(|| RwLock::new(HashMap::new()))
}

fn register_log_stream(entry: LogStreamEntry) -> Result<Handle, FfiError> {
    let h = NEXT_LOG_STREAM_HANDLE.fetch_add(1, Ordering::Relaxed);
    log_stream_registry()
        .write()
        .map_err(|_| FfiError::internal("log stream registry lock poisoned"))?
        .insert(h, Arc::new(entry));
    Ok(h)
}

fn get_log_stream(handle: Handle) -> Result<Arc<LogStreamEntry>, FfiError> {
    log_stream_registry()
        .read()
        .map_err(|_| FfiError::internal("log stream registry lock poisoned"))?
        .get(&handle)
        .cloned()
        .ok_or_else(|| FfiError::invalid_handle(handle))
}

/// Register an asynchronous log reader behind the FFI stream handle.
fn start_log_stream_from_stream<T: Send + 'static>(
    mut stream: impl tokio_stream::Stream<Item = microsandbox::MicrosandboxResult<T>>
    + Unpin
    + Send
    + 'static,
    wrap: fn(T) -> LogStreamRecord,
) -> Result<Handle, FfiError> {
    let (tx, rx) = tokio::sync::mpsc::channel::<LogStreamItem>(16);
    let closed = CancellationToken::new();
    let handle = register_log_stream(LogStreamEntry {
        receiver: tokio::sync::Mutex::new(rx),
        closed: closed.clone(),
    })?;

    tokio::spawn(async move {
        closed
            .run_until_cancelled(async move {
                while let Some(item) = stream.next().await {
                    if tx.send(item.map(wrap)).await.is_err() {
                        break;
                    }
                }
            })
            .await;
    });
    Ok(handle)
}

/// Start a log stream against a live sandbox handle. Returns
/// `{"stream_handle":<u64>}`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_log_stream(
    cancel_id: u64,
    handle: Handle,
    opts_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let opts = parse_log_stream_options(opts_json)?;
        Ok(Box::pin(async move {
            let sb = get(handle)?;
            let stream = sb.log_stream(&opts).await.map_err(FfiError::from)?;
            let sh = start_log_stream_from_stream(stream, LogStreamRecord::Log)?;
            Ok(format!(r#"{{"stream_handle":{sh}}}"#))
        }))
    })
}

/// Start a log stream against a sandbox identified by name (no live handle
/// required). Returns `{"stream_handle":<u64>}`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_handle_log_stream(
    cancel_id: u64,
    name: *const c_char,
    opts_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let name = unsafe { cstr(name) }?.to_owned();
        let opts = parse_log_stream_options(opts_json)?;
        Ok(Box::pin(async move {
            let handle = sandbox_record(&name).await.map_err(FfiError::from)?;
            let stream = handle.log_stream(&opts).await.map_err(FfiError::from)?;
            let sh = start_log_stream_from_stream(stream, LogStreamRecord::Log)?;
            Ok(format!(r#"{{"stream_handle":{sh}}}"#))
        }))
    })
}

/// Open a local sandbox's typed event stream.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_event_stream(
    cancel_id: u64,
    handle: Handle,
    opts_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let opts = parse_event_stream_options(opts_json)?;
        Ok(Box::pin(async move {
            let sandbox = get(handle)?;
            let stream = sandbox.event_stream(&opts).await.map_err(FfiError::from)?;
            let sh = start_log_stream_from_stream(stream, |event| {
                LogStreamRecord::Event(Box::new(event))
            })?;
            Ok(format!(r#"{{"stream_handle":{sh}}}"#))
        }))
    })
}

/// Stream events by name or across every journal in this context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_context_event_stream(
    cancel_id: u64,
    context_handle: Handle,
    name: *const c_char,
    opts_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    let published = Arc::new(AtomicU64::new(0));
    let publication = Arc::clone(&published);
    let result = run_c(cancel_id, buf, buf_len, || {
        let name = if name.is_null() {
            None
        } else {
            Some(unsafe { cstr(name) }?)
        };
        let context = context::get(context_handle)?;
        let opts = parse_event_stream_options(opts_json)?;
        Ok(Box::pin(async move {
            let stream = context
                .sandboxes()
                .event_stream(name.as_deref(), &opts)
                .await?;
            let handle = start_log_stream_from_stream(stream, |event| {
                LogStreamRecord::Event(Box::new(event))
            })?;
            publication.store(handle, Ordering::Release);
            Ok(format!(r#"{{"stream_handle":{handle}}}"#))
        }))
    });
    if !result.is_null() {
        let handle = published.load(Ordering::Acquire);
        if handle != 0 {
            let _ = close_log_stream(handle);
        }
    }
    result
}

/// Block for the next log entry on this stream. Returns a single log-entry
/// JSON object, or `{"done":true}` when the stream has ended.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_log_recv(
    cancel_id: u64,
    stream_handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    let result: Result<(), FfiError> = (|| -> Result<(), FfiError> {
        let token = lookup_cancel_token(cancel_id)?;
        let entry = get_log_stream(stream_handle)?;
        let mut recv = entry
            .receiver
            .try_lock()
            .map_err(|_| FfiError::internal("log stream mutex busy"))?;
        let json = rt().block_on(async {
            tokio::select! {
                _ = entry.closed.cancelled() => Ok(r#"{"done":true}"#.to_string()),
                item = recv.recv() => {
                    match item {
                        None => Ok(r#"{"done":true}"#.to_string()),
                        Some(Ok(LogStreamRecord::Log(e))) => serde_json::to_string(&log_entry_json(e))
                            .map_err(|e| FfiError::internal(format!("serialise log entry: {e}"))),
                        Some(Ok(LogStreamRecord::Event(e))) => serde_json::to_string(&e)
                            .map_err(|e| FfiError::internal(format!("serialise sandbox event: {e}"))),
                        Some(Err(e)) => Err(FfiError::from(e)),
                    }
                }
                _ = token.cancelled() => Err(FfiError::new(error_kind::CANCELLED, "cancelled")),
            }
        })?;
        write_output(buf, buf_len, &json)
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

fn close_log_stream(handle: Handle) -> Result<(), FfiError> {
    let entry = log_stream_registry()
        .write()
        .map_err(|_| FfiError::internal("log stream registry lock poisoned"))?
        .remove(&handle);
    if let Some(entry) = entry {
        entry.closed.cancel();
    }
    Ok(())
}

/// Close a log stream, waking a pending read and stopping its driver task.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_log_close(
    stream_handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run(buf, buf_len, || {
        close_log_stream(stream_handle)?;
        Ok(r#"{"ok":true}"#.into())
    })
}

// ---------------------------------------------------------------------------
// Exec streaming
//
// msb_sandbox_exec_stream — starts a streaming exec, returns an exec handle.
// msb_exec_recv           — receive the next event (blocks until one arrives
//                           or the stream ends). Returns {"done":true} when
//                           the process has exited and all events are drained.
// msb_exec_close          — drop the exec handle (does not kill the process).
//
// Event JSON shapes:
//   {"event":"started","pid":<u32>}
//   {"event":"stdout","data":"<base64>"}
//   {"event":"stderr","data":"<base64>"}
//   {"event":"exited","code":<i32>}
//   {"event":"done"}   — returned by msb_exec_recv when stream has ended
// ---------------------------------------------------------------------------

/// Start a streaming exec session. Returns `{"exec_handle":<u64>}`.
/// The exec handle MUST be released with msb_exec_close when done.
///
/// exec_opts_json: same schema as msb_sandbox_exec (args, cwd, timeout_secs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_exec_stream(
    cancel_id: u64,
    handle: Handle,
    cmd: *const c_char,
    exec_opts_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        let cmd = unsafe { cstr(cmd) }?;
        let opts_raw = unsafe { cstr(exec_opts_json) }?;
        let mut opts: ExecOpts = serde_json::from_str(&opts_raw)
            .map_err(|e| FfiError::invalid_argument(format!("invalid exec opts: {e}")))?;
        let rlimits = decode_go_rlimits(std::mem::take(&mut opts.rlimits))?;
        let stdin_bytes = decode_exec_stdin(&opts)?;
        Ok(Box::pin(async move {
            let stdin_pipe = opts.stdin_pipe.unwrap_or(false);
            let exec_handle = sb
                .exec_stream_with(&cmd, |builder| {
                    configure_exec_options(builder, opts, stdin_bytes, rlimits)
                })
                .await
                .map_err(FfiError::from)?;
            let exec_h = register_exec(exec_handle)?;
            if stdin_pipe
                && let Ok(eh) = get_exec(exec_h)
                && let Ok(mut guard) = eh.handle.lock()
                && let Some(sink) = guard.take_stdin()
            {
                let _ = register_stdin(exec_h, sink);
            }
            Ok(format!(r#"{{"exec_handle":{exec_h}}}"#))
        }))
    })
}

/// Start a streaming exec of the sandbox's effective OCI entrypoint and CMD.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_exec_default_stream(
    cancel_id: u64,
    handle: Handle,
    exec_opts_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        let opts_raw = unsafe { cstr(exec_opts_json) }?;
        let mut opts: ExecOpts = serde_json::from_str(&opts_raw)
            .map_err(|e| FfiError::invalid_argument(format!("invalid exec opts: {e}")))?;
        let rlimits = decode_go_rlimits(std::mem::take(&mut opts.rlimits))?;
        let stdin_bytes = decode_exec_stdin(&opts)?;
        Ok(Box::pin(async move {
            let stdin_pipe = opts.stdin_pipe.unwrap_or(false);
            let exec_handle = sb
                .exec_default_stream_with(|builder| {
                    configure_exec_options(builder, opts, stdin_bytes, rlimits)
                })
                .await
                .map_err(FfiError::from)?;
            let exec_h = register_exec(exec_handle)?;
            if stdin_pipe
                && let Ok(entry) = get_exec(exec_h)
                && let Ok(mut guard) = entry.handle.lock()
                && let Some(sink) = guard.take_stdin()
            {
                let _ = register_stdin(exec_h, sink);
            }
            Ok(format!(r#"{{"exec_handle":{exec_h}}}"#))
        }))
    })
}

/// Receive the next event from a streaming exec session.
/// Blocks until an event is available or the stream ends.
/// Returns {"event":"done"} when all events have been consumed.
/// The exec handle remains valid after "done" until msb_exec_close is called.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_exec_recv(
    cancel_id: u64,
    exec_handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    // This function can't use run_c because it must hold the exec-handle
    // Mutex guard across the await. Instead it replicates the cancel-id
    // unregister contract inline: always unregister on return.
    let result: Result<(), FfiError> = (|| -> Result<(), FfiError> {
        let token = lookup_cancel_token(cancel_id)?;
        // Clone the Arc out so the read guard is dropped before block_on —
        // otherwise any register/remove of another exec handle would deadlock
        // while this recv blocks waiting for data.
        let entry = get_exec(exec_handle)?;
        let mut eh = entry
            .handle
            .lock()
            .map_err(|_| FfiError::internal("exec handle mutex poisoned"))?;
        let json = rt().block_on(async {
            tokio::select! {
                event = eh.recv() => {
                    let json = match event {
                        None => r#"{"event":"done"}"#.to_string(),
                        Some(ExecEvent::Started { pid }) => format!(r#"{{"event":"started","pid":{pid}}}"#),
                        Some(ExecEvent::Stdout(data)) => {
                            let b64 = base64::engine::general_purpose::STANDARD.encode(&data);
                            format!(r#"{{"event":"stdout","data":"{b64}"}}"#)
                        }
                        Some(ExecEvent::Stderr(data)) => {
                            let b64 = base64::engine::general_purpose::STANDARD.encode(&data);
                            format!(r#"{{"event":"stderr","data":"{b64}"}}"#)
                        }
                        Some(ExecEvent::Exited { code }) => format!(r#"{{"event":"exited","code":{code}}}"#),
                        Some(ExecEvent::Failed(failure)) => {
                            // ExecFailed is a typed payload (errno/path/etc.) on
                            // upstream main; serialise it through serde so the
                            // Go side gets a stable {"event":"failed","error":...}
                            // shape. Falls back to the structured `message` field
                            // on serialisation failure so we never lose the signal.
                            let payload = serde_json::to_value(&failure).unwrap_or_else(|_| {
                                serde_json::json!({"message": failure.message})
                            });
                            serde_json::json!({"event":"failed","error":payload}).to_string()
                        }
                        Some(ExecEvent::StdinError(error)) => {
                            let payload = serde_json::to_value(&error).unwrap_or_else(|_| {
                                serde_json::json!({"message": error.message})
                            });
                            serde_json::json!({"event":"stdin_error","error":payload}).to_string()
                        }
                    };
                    Ok::<_, FfiError>(json)
                }
                _ = token.cancelled() => Err(FfiError::new(error_kind::CANCELLED, "cancelled")),
            }
        })?;
        write_output(buf, buf_len, &json)
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

/// Release the exec handle. Does not kill the running process; use
/// msb_sandbox_exec_stream then msb_exec_close after the process exits,
/// or msb_exec_signal/kill to terminate it first.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_exec_close(
    cancel_id: u64,
    exec_handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    cancel_unregister(cancel_id);
    run(buf, buf_len, || {
        remove_exec(exec_handle)?.ok_or_else(|| FfiError::invalid_handle(exec_handle))?;
        remove_stdin(exec_handle);
        Ok(r#"{"ok":true}"#.into())
    })
}

/// Return the internal protocol ID for an exec session. Synchronous.
/// Returns `{"id":"<string>"}`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_exec_id(
    exec_handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run(buf, buf_len, || {
        let entry = get_exec(exec_handle)?;
        let eh = entry
            .handle
            .lock()
            .map_err(|_| FfiError::internal("exec handle mutex poisoned"))?;
        let id = eh.id();
        Ok(format!(r#"{{"id":"{id}"}}"#))
    })
}

/// Send a Unix signal to the running process.
/// signal: standard Unix signal number (e.g. 15 = SIGTERM, 9 = SIGKILL).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_exec_signal(
    cancel_id: u64,
    exec_handle: Handle,
    signal: i32,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    let result: Result<(), FfiError> = (|| -> Result<(), FfiError> {
        let token = lookup_cancel_token(cancel_id)?;
        let control = get_exec_control(exec_handle)?;
        rt().block_on(async {
            tokio::select! {
                r = control.signal(signal) => r.map_err(FfiError::from),
                _ = token.cancelled() => Err(FfiError::new(error_kind::CANCELLED, "cancelled")),
            }
        })?;
        write_output(buf, buf_len, r#"{"ok":true}"#)
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

/// Resize the pseudo-terminal for a running exec session.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_exec_resize(
    cancel_id: u64,
    exec_handle: Handle,
    rows: u16,
    cols: u16,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    let result: Result<(), FfiError> = (|| -> Result<(), FfiError> {
        let token = lookup_cancel_token(cancel_id)?;
        let control = get_exec_control(exec_handle)?;
        rt().block_on(async {
            tokio::select! {
                r = control.resize(rows, cols) => r.map_err(FfiError::from),
                _ = token.cancelled() => Err(FfiError::new(error_kind::CANCELLED, "cancelled")),
            }
        })?;
        write_output(buf, buf_len, r#"{"ok":true}"#)
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

// ---------------------------------------------------------------------------
// Exec stdin (write / close)
//
// Only valid when the exec session was started with stdin_pipe=true.
// data_b64 is standard base64-encoded bytes.
// ---------------------------------------------------------------------------

/// Write data to the stdin pipe of a running exec session.
/// data_b64 is standard base64. Returns `{"ok":true}` on success.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_exec_stdin_write(
    cancel_id: u64,
    exec_handle: Handle,
    data_b64: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    let result: Result<(), FfiError> = (|| -> Result<(), FfiError> {
        let token = lookup_cancel_token(cancel_id)?;
        let data_str = unsafe { cstr(data_b64) }?;
        let data = base64::engine::general_purpose::STANDARD
            .decode(data_str.as_bytes())
            .map_err(|e| FfiError::invalid_argument(format!("base64 decode: {e}")))?;
        let sink = get_stdin(exec_handle)?;
        rt().block_on(async {
            tokio::select! {
                r = sink.write(&data) => r.map_err(FfiError::from),
                _ = token.cancelled() => Err(FfiError::new(error_kind::CANCELLED, "cancelled")),
            }
        })?;
        write_output(buf, buf_len, r#"{"ok":true}"#)
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

/// Close the stdin pipe of a running exec session. Returns `{"ok":true}` on success.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_exec_stdin_close(
    cancel_id: u64,
    exec_handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    let result: Result<(), FfiError> = (|| -> Result<(), FfiError> {
        let token = lookup_cancel_token(cancel_id)?;
        let sink = get_stdin(exec_handle)?;
        rt().block_on(async {
            tokio::select! {
                r = sink.close() => r.map_err(FfiError::from),
                _ = token.cancelled() => Err(FfiError::new(error_kind::CANCELLED, "cancelled")),
            }
        })?;
        remove_stdin(exec_handle);
        write_output(buf, buf_len, r#"{"ok":true}"#)
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

// ---------------------------------------------------------------------------
// ExecHandle — collect / wait / kill
// ---------------------------------------------------------------------------

/// Collect all remaining stdout/stderr from a streaming exec and return ExecOutput.
/// Returns `{"stdout_b64":"...","stderr_b64":"...","exit_code":<int>}`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_exec_collect(
    cancel_id: u64,
    exec_handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    let result: Result<(), FfiError> = (|| -> Result<(), FfiError> {
        let token = lookup_cancel_token(cancel_id)?;
        let entry = get_exec(exec_handle)?;
        let mut eh = entry
            .handle
            .lock()
            .map_err(|_| FfiError::internal("exec handle mutex poisoned"))?;
        let output = rt().block_on(async {
            tokio::select! {
                r = eh.collect() => r.map_err(FfiError::from),
                _ = token.cancelled() => Err(FfiError::new(error_kind::CANCELLED, "cancelled")),
            }
        })?;
        let stdout_b64 = base64::engine::general_purpose::STANDARD.encode(output.stdout_bytes());
        let stderr_b64 = base64::engine::general_purpose::STANDARD.encode(output.stderr_bytes());
        let json = format!(
            r#"{{"stdout_b64":"{stdout_b64}","stderr_b64":"{stderr_b64}","exit_code":{code}}}"#,
            code = output.status().code,
        );
        write_output(buf, buf_len, &json)
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

/// Wait for the exec session to exit. Returns `{"exit_code":<int>}`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_exec_wait(
    cancel_id: u64,
    exec_handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    let result: Result<(), FfiError> = (|| -> Result<(), FfiError> {
        let token = lookup_cancel_token(cancel_id)?;
        let entry = get_exec(exec_handle)?;
        let mut eh = entry
            .handle
            .lock()
            .map_err(|_| FfiError::internal("exec handle mutex poisoned"))?;
        let status = rt().block_on(async {
            tokio::select! {
                r = eh.wait() => r.map_err(FfiError::from),
                _ = token.cancelled() => Err(FfiError::new(error_kind::CANCELLED, "cancelled")),
            }
        })?;
        let json = format!(r#"{{"exit_code":{}}}"#, status.code);
        write_output(buf, buf_len, &json)
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

/// Send SIGKILL to the running exec process. Returns `{"ok":true}`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_exec_kill(
    cancel_id: u64,
    exec_handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    let result: Result<(), FfiError> = (|| -> Result<(), FfiError> {
        let token = lookup_cancel_token(cancel_id)?;
        let control = get_exec_control(exec_handle)?;
        rt().block_on(async {
            tokio::select! {
                r = control.kill() => r.map_err(FfiError::from),
                _ = token.cancelled() => Err(FfiError::new(error_kind::CANCELLED, "cancelled")),
            }
        })?;
        write_output(buf, buf_len, r#"{"ok":true}"#)
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

// ---------------------------------------------------------------------------
// All-sandbox metrics
// ---------------------------------------------------------------------------

/// Return metrics for all running sandboxes.
/// Returns `{"sandboxes":{"<name>":{...metrics...},...}}`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_all_sandbox_metrics(
    cancel_id: u64,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    #[cfg(not(feature = "local"))]
    {
        run_c(cancel_id, buf, buf_len, || {
            Err(FfiError::from(microsandbox::MicrosandboxError::local_only(
                microsandbox::Operation::AllSandboxMetrics,
            )))
        })
    }
    #[cfg(feature = "local")]
    {
        run_c(cancel_id, buf, buf_len, || {
            Ok(Box::pin(async move {
                let backend = microsandbox::context::configured_context();
                let local = backend
                    .as_local()
                    .ok_or_else(|| FfiError::invalid_argument("metrics require a local backend"))?;
                let map = all_sandbox_metrics_local(local)
                    .await
                    .map_err(FfiError::from)?;
                let mut sandboxes = serde_json::Map::with_capacity(map.len());
                for (name, metrics) in &map {
                    sandboxes.insert(name.clone(), metrics_json(metrics));
                }
                Ok(serde_json::json!({ "sandboxes": sandboxes }).to_string())
            }))
        })
    }
}

// ---------------------------------------------------------------------------
// SandboxRecord metrics (by name, no live sandbox handle required)
// ---------------------------------------------------------------------------

/// Return metrics for a specific sandbox by name.
/// Returns the same metrics JSON shape as msb_sandbox_metrics.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_handle_metrics(
    cancel_id: u64,
    name: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let name_str = unsafe { cstr(name) }?.to_owned();
        Ok(Box::pin(async move {
            let handle = sandbox_record(&name_str).await.map_err(FfiError::from)?;
            let m = handle.metrics().await.map_err(FfiError::from)?;
            Ok(format!(
                r#"{{"cpu_percent":{cpu},"memory_bytes":{mem},"memory_limit_bytes":{lim},"disk_read_bytes":{dr},"disk_write_bytes":{dw},"net_rx_bytes":{rx},"net_tx_bytes":{tx},"uptime_secs":{up}}}"#,
                cpu = m.cpu_percent,
                mem = m.memory_bytes,
                lim = m.memory_limit_bytes,
                dr = m.disk_read_bytes,
                dw = m.disk_write_bytes,
                rx = m.net_rx_bytes,
                tx = m.net_tx_bytes,
                up = m.uptime.as_secs(),
            ))
        }))
    })
}

// ---------------------------------------------------------------------------
// Sandbox.removePersisted
// ---------------------------------------------------------------------------

/// Remove the sandbox's persisted filesystem + database state.
/// The sandbox must be stopped. Consumes the live handle.
/// Returns `{"ok":true}`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_remove_persisted(
    cancel_id: u64,
    handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = remove(handle)?.ok_or_else(|| FfiError::invalid_handle(handle))?;
        let owned = std::sync::Arc::try_unwrap(sb)
            .map_err(|_| FfiError::internal("sandbox handle still referenced"))?;
        Ok(Box::pin(async move {
            owned.remove_persisted().await.map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.to_string())
        }))
    })
}

// ---------------------------------------------------------------------------
// Volume.get
// ---------------------------------------------------------------------------

/// Look up a volume by name and return its metadata.
/// Returns `{"name":"...","quota_mib":<int|null>,"used_bytes":<int>,
///           "labels":{"k":"v",...},"created_at_unix":<int|null>}`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_volume_get(
    cancel_id: u64,
    name: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let name_str = unsafe { cstr(name) }?.to_owned();
        Ok(Box::pin(async move {
            let vh = Volume::get(&name_str).await.map_err(FfiError::from)?;
            Ok(volume_handle_json(&vh))
        }))
    })
}

/// Return the cloud account's always-present default volume metadata.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_volume_get_default(
    cancel_id: u64,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        Ok(Box::pin(async move {
            let vh = Volume::get_default().await.map_err(FfiError::from)?;
            Ok(volume_handle_json(&vh))
        }))
    })
}

/// Dispatch a buffered volume filesystem operation for the Go binding.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_volume_fs_op(
    cancel_id: u64,
    target: *const c_char,
    op: *const c_char,
    args_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let target = unsafe { cstr(target) }?;
        let op = unsafe { cstr(op) }?;
        let args: serde_json::Value =
            serde_json::from_str(&unsafe { cstr(args_json) }?).map_err(|error| {
                FfiError::invalid_argument(format!("invalid volume fs args: {error}"))
            })?;
        Ok(Box::pin(async move {
            volume_fs::dispatch(&target, &op, &args).await
        }))
    })
}

/// Returns the upstream `microsandbox` crate version this FFI was built against.
/// Synchronous; no Rust-side state is touched. The Go SDK exposes this so callers
/// can verify the loaded library matches the expected runtime.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_version(buf: *mut c_uchar, buf_len: usize) -> *mut c_char {
    run(buf, buf_len, || {
        let v = env!("CARGO_PKG_VERSION");
        Ok(format!(r#"{{"version":"{v}"}}"#))
    })
}

/// Return secret-safe information about the active default backend.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_default_backend_info(
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run(buf, buf_len, || {
        serde_json::to_string(&microsandbox::configured_context().info()?)
            .map_err(|error| FfiError::internal(format!("serialize backend info: {error}")))
    })
}

// ---------------------------------------------------------------------------
// Image cache
// ---------------------------------------------------------------------------

/// Serialise an `ImageHandle` to the public JSON shape used by the Go SDK.
#[cfg(feature = "local")]
fn image_handle_json(h: &microsandbox::image::ImageHandle) -> serde_json::Value {
    serde_json::json!({
        "reference": h.reference(),
        "manifest_digest": h.manifest_digest(),
        "architecture": h.architecture(),
        "os": h.os(),
        "layer_count": h.layer_count(),
        "size_bytes": h.size_bytes(),
        "created_at_unix": h.created_at().map(|t| t.timestamp()),
        "last_used_at_unix": h.last_used_at().map(|t| t.timestamp()),
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_image_get(
    cancel_id: u64,
    reference: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    #[cfg(not(feature = "local"))]
    {
        run_c(cancel_id, buf, buf_len, || {
            Err(FfiError::from(microsandbox::MicrosandboxError::local_only(
                microsandbox::Operation::ImageGet,
            )))
        })
    }
    #[cfg(feature = "local")]
    {
        run_c(cancel_id, buf, buf_len, || {
            let reference = unsafe { cstr(reference) }?;
            Ok(Box::pin(async move {
                let backend = microsandbox::context::configured_context();
                let local = backend.as_local().ok_or_else(|| {
                    FfiError::invalid_argument("image ops require a local backend")
                })?;
                let h = microsandbox::image::Image::get_local(local, &reference)
                    .await
                    .map_err(FfiError::from)?;
                Ok(image_handle_json(&h).to_string())
            }))
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_image_list(
    cancel_id: u64,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    #[cfg(not(feature = "local"))]
    {
        run_c(cancel_id, buf, buf_len, || {
            Err(FfiError::from(microsandbox::MicrosandboxError::local_only(
                microsandbox::Operation::ImageList,
            )))
        })
    }
    #[cfg(feature = "local")]
    {
        run_c(cancel_id, buf, buf_len, || {
            Ok(Box::pin(async move {
                let backend = microsandbox::context::configured_context();
                let local = backend.as_local().ok_or_else(|| {
                    FfiError::invalid_argument("image ops require a local backend")
                })?;
                let handles = microsandbox::image::Image::list_local(local)
                    .await
                    .map_err(FfiError::from)?;
                let arr: Vec<serde_json::Value> = handles.iter().map(image_handle_json).collect();
                Ok(serde_json::Value::Array(arr).to_string())
            }))
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_image_inspect(
    cancel_id: u64,
    reference: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    #[cfg(not(feature = "local"))]
    {
        run_c(cancel_id, buf, buf_len, || {
            Err(FfiError::from(microsandbox::MicrosandboxError::local_only(
                microsandbox::Operation::ImageInspect,
            )))
        })
    }
    #[cfg(feature = "local")]
    {
        run_c(cancel_id, buf, buf_len, || {
            let reference = unsafe { cstr(reference) }?;
            Ok(Box::pin(async move {
                let backend = microsandbox::context::configured_context();
                let local = backend.as_local().ok_or_else(|| {
                    FfiError::invalid_argument("image ops require a local backend")
                })?;
                let detail = microsandbox::image::Image::inspect_local(local, &reference)
                    .await
                    .map_err(FfiError::from)?;
                let config = detail.config.as_ref().map(|c| {
                    serde_json::json!({
                        "digest": c.digest,
                        "env": c.env,
                        "cmd": c.cmd,
                        "entrypoint": c.entrypoint,
                        "working_dir": c.working_dir,
                        "user": c.user,
                        "labels": c.labels,
                        "stop_signal": c.stop_signal,
                    })
                });
                let layers: Vec<serde_json::Value> = detail
                    .layers
                    .iter()
                    .map(|l| {
                        serde_json::json!({
                            "diff_id": l.diff_id,
                            "blob_digest": l.blob_digest,
                            "media_type": l.media_type,
                            "compressed_size_bytes": l.compressed_size_bytes,
                            "erofs_size_bytes": l.erofs_size_bytes,
                            "position": l.position,
                        })
                    })
                    .collect();
                let mut obj = image_handle_json(&detail.handle);
                if let serde_json::Value::Object(ref mut map) = obj {
                    map.insert(
                        "config".to_string(),
                        config.unwrap_or(serde_json::Value::Null),
                    );
                    map.insert("layers".to_string(), serde_json::Value::Array(layers));
                }
                Ok(obj.to_string())
            }))
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_image_remove(
    cancel_id: u64,
    reference: *const c_char,
    force: bool,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    #[cfg(not(feature = "local"))]
    {
        run_c(cancel_id, buf, buf_len, || {
            Err(FfiError::from(microsandbox::MicrosandboxError::local_only(
                microsandbox::Operation::ImageRemove,
            )))
        })
    }
    #[cfg(feature = "local")]
    {
        run_c(cancel_id, buf, buf_len, || {
            let reference = unsafe { cstr(reference) }?;
            Ok(Box::pin(async move {
                let backend = microsandbox::context::configured_context();
                let local = backend.as_local().ok_or_else(|| {
                    FfiError::invalid_argument("image ops require a local backend")
                })?;
                microsandbox::image::Image::remove_local(local, &reference, force)
                    .await
                    .map_err(FfiError::from)?;
                Ok(r#"{"ok":true}"#.into())
            }))
        })
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ImagePruneOptionsRequest {
    #[serde(default)]
    dangling_only: bool,
    #[serde(default)]
    cache_dir: Option<std::path::PathBuf>,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_image_prune(
    cancel_id: u64,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    #[cfg(not(feature = "local"))]
    {
        run_c(cancel_id, buf, buf_len, || {
            Err(FfiError::from(microsandbox::MicrosandboxError::local_only(
                microsandbox::Operation::ImagePrune,
            )))
        })
    }
    #[cfg(feature = "local")]
    {
        run_c(cancel_id, buf, buf_len, || {
            Ok(Box::pin(async move {
                let backend = microsandbox::context::configured_context();
                let local = backend.as_local().ok_or_else(|| {
                    FfiError::invalid_argument("image ops require a local backend")
                })?;
                let report = microsandbox::image::Image::prune_local(local)
                    .await
                    .map_err(FfiError::from)?;
                Ok(serde_json::json!({
                    "image_refs_removed": report.image_refs_removed,
                    "manifests_removed": report.manifests_removed,
                    "layers_removed": report.layers_removed,
                    "fsmeta_removed": report.fsmeta_removed,
                    "vmdk_removed": report.vmdk_removed,
                    "flat_refs_removed": report.flat_refs_removed,
                    "flat_blobs_removed": report.flat_blobs_removed,
                    "skipped_in_use": report.skipped_in_use,
                    "bytes_reclaimed": report.bytes_reclaimed,
                })
                .to_string())
            }))
        })
    }
}

/// Prune cached image data with explicit options. `options_json` selects the
/// prune mode; `{"dangling_only":true}` removes only unpinned, unreferenced
/// manifests and never removes an image reference.
/// Capability probe: whether this native library supports `cache_dir` in
/// `msb_image_prune_with_options`.
#[unsafe(no_mangle)]
pub extern "C" fn msb_image_prune_supports_cache_dir() -> bool {
    true
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_image_prune_with_options(
    cancel_id: u64,
    options_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    #[cfg(not(feature = "local"))]
    {
        run_c(cancel_id, buf, buf_len, || {
            Err(FfiError::from(microsandbox::MicrosandboxError::local_only(
                microsandbox::Operation::ImagePrune,
            )))
        })
    }
    #[cfg(feature = "local")]
    {
        run_c(cancel_id, buf, buf_len, || {
            let raw_options = unsafe { cstr(options_json) }?;
            let request: ImagePruneOptionsRequest =
                serde_json::from_str(&raw_options).map_err(|error| {
                    FfiError::invalid_argument(format!("invalid image prune options: {error}"))
                })?;
            let cache_dir = match request.cache_dir {
                Some(path) if path.as_os_str().is_empty() => {
                    return Err(FfiError::invalid_argument(
                        "image cache directory must not be empty",
                    ));
                }
                Some(path) => Some(std::path::absolute(&path).map_err(|error| {
                    FfiError::invalid_argument(format!("resolve cache_dir: {error}"))
                })?),
                None => None,
            };
            let options = microsandbox::image::ImagePruneOptions {
                dangling_only: request.dangling_only,
                keep_references: Vec::new(),
                cache_dir,
            };
            Ok(Box::pin(async move {
                let backend = microsandbox::context::configured_context();
                let local = backend.as_local().ok_or_else(|| {
                    FfiError::invalid_argument("image ops require a local backend")
                })?;
                let report = microsandbox::image::Image::prune_local_with_options(local, &options)
                    .await
                    .map_err(FfiError::from)?;
                Ok(serde_json::json!({
                    "image_refs_removed": report.image_refs_removed,
                    "manifests_removed": report.manifests_removed,
                    "layers_removed": report.layers_removed,
                    "fsmeta_removed": report.fsmeta_removed,
                    "vmdk_removed": report.vmdk_removed,
                    "flat_refs_removed": report.flat_refs_removed,
                    "flat_blobs_removed": report.flat_blobs_removed,
                    "skipped_in_use": report.skipped_in_use,
                    "bytes_reclaimed": report.bytes_reclaimed,
                })
                .to_string())
            }))
        })
    }
}

/// Load images from a local archive (`docker save` tarball or OCI Image
/// Layout) into the cache. `tags_json` is a JSON array of extra references
/// applied to the first image in the archive. Returns a JSON array of image
/// handles, one per imported reference.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_image_load(
    cancel_id: u64,
    input_path: *const c_char,
    tags_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    #[cfg(not(feature = "local"))]
    {
        run_c(cancel_id, buf, buf_len, || {
            Err(FfiError::from(microsandbox::MicrosandboxError::local_only(
                microsandbox::Operation::ImageLoad,
            )))
        })
    }
    #[cfg(feature = "local")]
    {
        run_c(cancel_id, buf, buf_len, || {
            let input_path = unsafe { cstr(input_path) }?;
            let raw_tags = unsafe { cstr(tags_json) }?;
            let tags: Vec<String> = serde_json::from_str(&raw_tags)
                .map_err(|e| FfiError::invalid_argument(format!("invalid tags payload: {e}")))?;
            Ok(Box::pin(async move {
                let backend = microsandbox::context::configured_context();
                let local = backend.as_local().ok_or_else(|| {
                    FfiError::invalid_argument("image ops require a local backend")
                })?;
                let handles = microsandbox::image::Image::load_local(
                    local,
                    std::path::Path::new(&input_path),
                    tags,
                )
                .await
                .map_err(FfiError::from)?;
                let arr: Vec<serde_json::Value> = handles.iter().map(image_handle_json).collect();
                Ok(serde_json::Value::Array(arr).to_string())
            }))
        })
    }
}

/// Save cached images to an archive file. `references_json` is a JSON array
/// of image references; `format` is `"docker"` or `"oci"` (empty/null means
/// docker).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_image_save(
    cancel_id: u64,
    references_json: *const c_char,
    output_path: *const c_char,
    format: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    #[cfg(not(feature = "local"))]
    {
        run_c(cancel_id, buf, buf_len, || {
            Err(FfiError::from(microsandbox::MicrosandboxError::local_only(
                microsandbox::Operation::ImageSave,
            )))
        })
    }
    #[cfg(feature = "local")]
    {
        run_c(cancel_id, buf, buf_len, || {
            let raw_references = unsafe { cstr(references_json) }?;
            let references: Vec<String> = serde_json::from_str(&raw_references).map_err(|e| {
                FfiError::invalid_argument(format!("invalid references payload: {e}"))
            })?;
            if references.is_empty() {
                return Err(FfiError::invalid_argument(
                    "at least one image reference is required",
                ));
            }
            let output_path = unsafe { cstr(output_path) }?;
            let format = match unsafe { cstr(format) }?.as_str() {
                "" | "docker" => microsandbox::ImageArchiveFormat::Docker,
                "oci" => microsandbox::ImageArchiveFormat::Oci,
                other => {
                    return Err(FfiError::invalid_argument(format!(
                        "invalid archive format '{other}': expected 'docker' or 'oci'"
                    )));
                }
            };
            Ok(Box::pin(async move {
                let backend = microsandbox::context::configured_context();
                let local = backend.as_local().ok_or_else(|| {
                    FfiError::invalid_argument("image ops require a local backend")
                })?;
                microsandbox::image::Image::save_local(
                    local,
                    &references,
                    std::path::Path::new(&output_path),
                    format,
                )
                .await
                .map_err(FfiError::from)?;
                Ok(r#"{"ok":true}"#.into())
            }))
        })
    }
}

// ---------------------------------------------------------------------------
// Snapshots
// ---------------------------------------------------------------------------

fn snapshot_format_str(f: SnapshotFormat) -> &'static str {
    match f {
        SnapshotFormat::Raw => "raw",
        SnapshotFormat::Qcow2 => "qcow2",
    }
}

fn snapshot_scope_str(scope: SnapshotScope) -> &'static str {
    match scope {
        SnapshotScope::Disk => "disk",
        SnapshotScope::Full => "full",
    }
}

async fn snapshot_json(s: &Snapshot) -> Result<serde_json::Value, FfiError> {
    let manifest = s.manifest().await.map_err(FfiError::from)?;
    let labels = s.labels().await.map_err(FfiError::from)?;
    let (
        state_kind,
        format,
        fstype,
        upper_file,
        upper_integrity_algorithm,
        upper_integrity_digest,
        upper_integrity_root,
        upper_integrity_logical_size,
        upper_integrity_leaf_size,
        checkpoint_id,
        checkpoint_manifest_digest,
    ) = match &manifest.state {
        microsandbox::snapshot::SnapshotState::File(state) => {
            let head = state.head_layer().ok();
            let integrity = head.and_then(|layer| layer.payload.integrity.as_ref());
            let (root, logical_size, leaf_size) = match integrity {
                Some(microsandbox::UpperIntegrity::FileMerkleBlake3V1 {
                    root,
                    logical_size,
                    leaf_size,
                }) => (Some(root.as_str()), Some(*logical_size), Some(*leaf_size)),
                _ => (None, None, None),
            };
            (
                "file",
                Some(snapshot_format_str(state.disk_format)),
                Some(state.filesystem.as_str()),
                head.map(|layer| state.layer_path(layer).to_string_lossy().into_owned()),
                integrity.map(microsandbox::UpperIntegrity::algorithm),
                integrity.map(microsandbox::UpperIntegrity::value),
                root,
                logical_size,
                leaf_size,
                None,
                None,
            )
        }
        microsandbox::snapshot::SnapshotState::Checkpoint(state) => (
            "checkpoint",
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(state.checkpoint_id.as_str()),
            Some(state.checkpoint_root.as_str()),
        ),
    };
    Ok(serde_json::json!({
        "head_update": s.head_update(),
        "id": s.id(),
        "path": s.path().ok().map(|path| path.to_string_lossy().into_owned()),
        "reference": s.reference().value(),
        "reference_kind": s.reference().kind(),
        "digest": s.digest(),
        "size_bytes": s.size_bytes(),
        "image_ref": manifest.image.reference,
        "image_manifest_digest": manifest.image.manifest_digest,
        "scope": snapshot_scope_str(manifest.scope),
        "state_kind": state_kind,
        "format": format,
        "fstype": fstype,
        "upper_file": upper_file,
        "upper_integrity_algorithm": upper_integrity_algorithm,
        "upper_integrity_digest": upper_integrity_digest,
        "upper_integrity_root": upper_integrity_root,
        "upper_integrity_logical_size": upper_integrity_logical_size,
        "upper_integrity_leaf_size": upper_integrity_leaf_size,
        "checkpoint_id": checkpoint_id,
        "checkpoint_manifest_digest": checkpoint_manifest_digest,
        "parent": manifest.parent,
        "created_at": manifest.capture.created_at,
        "labels": labels,
        "source_sandbox": manifest.capture.source_lineage,
    }))
}

fn snapshot_handle_json(h: &microsandbox::Checkpoint) -> serde_json::Value {
    serde_json::json!({
        "id": h.id(),
        "digest": h.digest(),
        "name": h.name(),
        "group": h.group(),
        "head_update": h.head_update(),
        "parent_digest": h.parent_digest(),
        "image_ref": h.image_ref(),
        "scope": snapshot_scope_str(h.scope()),
        "state_kind": h.state_kind().as_str(),
        "format": h.format().map(snapshot_format_str),
        "fstype": h.fstype(),
        "checkpoint_manifest_digest": h.checkpoint_manifest_digest(),
        "size_bytes": h.size_bytes(),
        "locality": h.locality(),
        "availability": h.availability(),
        "migration_state": h.migration_state(),
        "migration_error_code": h.migration_error_code(),
        "created_at_unix": h.created_at().and_utc().timestamp(),
        "path": h.path().ok().map(|path| path.to_string_lossy().into_owned()),
        "reference": h.reference().value(),
        "reference_kind": h.reference().kind(),
    })
}

fn verify_report_json(report: microsandbox::snapshot::SnapshotVerifyReport) -> serde_json::Value {
    let upper = match report.upper {
        UpperVerifyStatus::NotRecorded => serde_json::json!({"kind":"not_recorded"}),
        UpperVerifyStatus::Verified { algorithm, digest } => {
            serde_json::json!({"kind":"verified","algorithm":algorithm,"digest":digest})
        }
    };
    let checkpoint = report
        .checkpoint
        .map(|checkpoint| serde_json::json!({"kind":"verified","root":checkpoint.root}));
    serde_json::json!({
        "digest": report.digest,
        "path": report.path.display().to_string(),
        "upper": upper,
        "checkpoint": checkpoint,
        "coverage": report.coverage,
    })
}

fn parse_snapshot_reference(
    value: String,
    reference_kind: &str,
) -> Result<SnapshotReference, FfiError> {
    match reference_kind {
        "" | "auto" => Ok(SnapshotReference::auto(value)),
        "id" => Ok(SnapshotReference::id(value)),
        "path" => Ok(SnapshotReference::path(value)),
        other => Err(FfiError::invalid_argument(format!(
            "unknown snapshot reference kind: {other}"
        ))),
    }
}

fn snapshot_builder_from_opts(
    source_sandbox: String,
    opts: SnapshotCreateOpts,
) -> Result<microsandbox::SnapshotBuilder, FfiError> {
    snapshot_builder_in(
        microsandbox::context::configured_context(),
        source_sandbox,
        opts,
    )
}

fn snapshot_builder_in(
    context: std::sync::Arc<dyn microsandbox::Context>,
    source_sandbox: String,
    opts: SnapshotCreateOpts,
) -> Result<microsandbox::SnapshotBuilder, FfiError> {
    let mut builder = context
        .checkpoints()
        .builder(opts.name.unwrap_or_default())
        .from_sandbox(source_sandbox)
        .guest_flush(opts.guest_flush);
    if let Some(group) = opts.group {
        builder = builder.group(group);
    }
    if let Some(dest_dir) = opts.dest_dir {
        builder = builder.dest_dir(PathBuf::from(dest_dir));
    }
    for (k, v) in opts.labels {
        builder = builder.label(k, v);
    }
    if opts.force {
        builder = builder.force();
    }
    if opts.record_integrity {
        builder = builder.record_integrity();
    }
    if opts.full {
        builder = builder.full();
    }
    Ok(builder)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_handle_snapshot(
    cancel_id: u64,
    sandbox_name: *const c_char,
    snapshot_name: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sandbox_name = unsafe { cstr(sandbox_name) }?;
        let snapshot_name = unsafe { cstr(snapshot_name) }?;
        Ok(Box::pin(async move {
            let context = microsandbox::configured_context();
            let h = context
                .sandbox_ops()
                .get(context.clone(), &sandbox_name)
                .await?;
            let config = context
                .checkpoints()
                .builder(snapshot_name)
                .from_sandbox(&sandbox_name)
                .build()?;
            let snap = context
                .snapshot_ops()
                .create_from(context.clone(), config, &h.id())
                .await?;
            Ok(snapshot_json(&snap).await?.to_string())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_snapshot_create(
    cancel_id: u64,
    source_sandbox: *const c_char,
    opts_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let source_sandbox = unsafe { cstr(source_sandbox) }?;
        let opts_raw = unsafe { cstr(opts_json) }?;
        let opts: SnapshotCreateOpts = serde_json::from_str(&opts_raw)
            .map_err(|e| FfiError::invalid_argument(format!("invalid opts JSON: {e}")))?;
        let builder = snapshot_builder_from_opts(source_sandbox, opts)?;
        Ok(Box::pin(async move {
            let snap = builder.create().await.map_err(FfiError::from)?;
            Ok(snapshot_json(&snap).await?.to_string())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_snapshot_create_archive(
    cancel_id: u64,
    source_sandbox: *const c_char,
    archive_path: *const c_char,
    opts_json: *const c_char,
    plain_tar: bool,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let source_sandbox = unsafe { cstr(source_sandbox) }?;
        let archive_path = unsafe { cstr(archive_path) }?;
        let opts_raw = unsafe { cstr(opts_json) }?;
        let opts: SnapshotCreateOpts = serde_json::from_str(&opts_raw)
            .map_err(|e| FfiError::invalid_argument(format!("invalid opts JSON: {e}")))?;
        let builder = snapshot_builder_from_opts(source_sandbox, opts)?;
        Ok(Box::pin(async move {
            let archive = builder
                .create_archive(archive_path, plain_tar)
                .await
                .map_err(FfiError::from)?;
            Ok(serde_json::json!({
                "id": archive.id().as_str(),
                "descriptor_digest": archive.descriptor_digest(),
                "path": archive.path().display().to_string(),
            })
            .to_string())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_snapshot_open(
    cancel_id: u64,
    reference: *const c_char,
    reference_kind: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let reference = unsafe { cstr(reference) }?;
        let reference_kind = unsafe { cstr(reference_kind) }?;
        let reference = parse_snapshot_reference(reference, &reference_kind)?;
        Ok(Box::pin(async move {
            let snap = Snapshot::open_ref(reference)
                .await
                .map_err(FfiError::from)?;
            Ok(snapshot_json(&snap).await?.to_string())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_snapshot_verify(
    cancel_id: u64,
    reference: *const c_char,
    reference_kind: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let reference = unsafe { cstr(reference) }?;
        let reference_kind = unsafe { cstr(reference_kind) }?;
        let reference = parse_snapshot_reference(reference, &reference_kind)?;
        Ok(Box::pin(async move {
            let snap = Snapshot::open_ref(reference)
                .await
                .map_err(FfiError::from)?;
            let report = snap.verify().await.map_err(FfiError::from)?;
            Ok(verify_report_json(report).to_string())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_snapshot_get(
    cancel_id: u64,
    name_or_digest: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let name_or_digest = unsafe { cstr(name_or_digest) }?;
        Ok(Box::pin(async move {
            let h = Snapshot::get(&name_or_digest)
                .await
                .map_err(FfiError::from)?;
            Ok(snapshot_handle_json(&h).to_string())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_snapshot_list(
    cancel_id: u64,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        Ok(Box::pin(async move {
            let handles = Snapshot::list().await.map_err(FfiError::from)?;
            let arr: Vec<serde_json::Value> = handles.iter().map(snapshot_handle_json).collect();
            Ok(serde_json::Value::Array(arr).to_string())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_snapshot_list_dir(
    cancel_id: u64,
    dir: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let dir = unsafe { cstr(dir) }?;
        Ok(Box::pin(async move {
            let snaps = Snapshot::list_dir(PathBuf::from(dir))
                .await
                .map_err(FfiError::from)?;
            let mut arr = Vec::with_capacity(snaps.len());
            for snapshot in &snaps {
                arr.push(snapshot_json(snapshot).await?);
            }
            Ok(serde_json::Value::Array(arr).to_string())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_snapshot_remove(
    cancel_id: u64,
    reference: *const c_char,
    reference_kind: *const c_char,
    force: bool,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let reference = unsafe { cstr(reference) }?;
        let reference_kind = unsafe { cstr(reference_kind) }?;
        let reference = parse_snapshot_reference(reference, &reference_kind)?;
        Ok(Box::pin(async move {
            Snapshot::remove_ref(reference, force)
                .await
                .map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_snapshot_reindex(
    cancel_id: u64,
    dir: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let dir = unsafe { cstr(dir) }?;
        Ok(Box::pin(async move {
            let indexed = if dir.is_empty() {
                Snapshot::reindex_default().await
            } else {
                Snapshot::reindex(PathBuf::from(dir)).await
            }
            .map_err(FfiError::from)?;
            Ok(format!(r#"{{"indexed":{indexed}}}"#))
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_snapshot_export(
    cancel_id: u64,
    reference: *const c_char,
    reference_kind: *const c_char,
    out: *const c_char,
    opts_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let reference = unsafe { cstr(reference) }?;
        let reference_kind = unsafe { cstr(reference_kind) }?;
        let reference = parse_snapshot_reference(reference, &reference_kind)?;
        let out = unsafe { cstr(out) }?;
        let opts_raw = unsafe { cstr(opts_json) }?;
        let opts: SnapshotSaveOptsJson = serde_json::from_str(&opts_raw)
            .map_err(|e| FfiError::invalid_argument(format!("invalid opts JSON: {e}")))?;
        Ok(Box::pin(async move {
            let backend = configured_context();
            backend
                .snapshot_ops()
                .save(
                    reference,
                    &PathBuf::from(out),
                    SaveOpts {
                        compatibility: opts.compatibility,
                        with_parents: opts.with_parents,
                        with_image: opts.with_image,
                        plain_tar: opts.plain_tar,
                        since: opts.since,
                        last_layers: opts.last_layers,
                    },
                )
                .await
                .map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_snapshot_copy(
    cancel_id: u64,
    reference: *const c_char,
    reference_kind: *const c_char,
    output_archive_path: *const c_char,
    opts_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let reference = unsafe { cstr(reference) }?;
        let reference_kind = unsafe { cstr(reference_kind) }?;
        let reference = parse_snapshot_reference(reference, &reference_kind)?;
        let output_archive_path = unsafe { cstr(output_archive_path) }?;
        let opts_raw = unsafe { cstr(opts_json) }?;
        let opts: SnapshotCopyOpts = serde_json::from_str(&opts_raw)
            .map_err(|e| FfiError::invalid_argument(format!("invalid opts JSON: {e}")))?;
        Ok(Box::pin(async move {
            let snapshot = Snapshot::open_ref(reference)
                .await
                .map_err(FfiError::from)?;
            snapshot
                .copy_to(output_archive_path)
                .labels(opts.labels.into_iter().collect())
                .record_integrity(opts.record_integrity)
                .save()
                .await
                .map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_snapshot_import(
    cancel_id: u64,
    archive: *const c_char,
    dest: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let archive = unsafe { cstr(archive) }?;
        let dest = unsafe { cstr(dest) }?;
        let dest = if dest.is_empty() {
            None
        } else {
            Some(PathBuf::from(dest))
        };
        Ok(Box::pin(async move {
            let h = Snapshot::load(&PathBuf::from(archive), dest.as_deref())
                .await
                .map_err(FfiError::from)?;
            Ok(snapshot_handle_json(&h).to_string())
        }))
    })
}

/// Import a dependent archive with an explicit base without changing the existing import ABI.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_snapshot_import_with_base(
    cancel_id: u64,
    archive: *const c_char,
    dest: *const c_char,
    base: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let archive = PathBuf::from(unsafe { cstr(archive) }?);
        let dest = unsafe { cstr(dest) }?;
        let base = unsafe { cstr(base) }?;
        let dest = if dest.is_empty() {
            None
        } else {
            Some(PathBuf::from(dest))
        };
        Ok(Box::pin(async move {
            let h = Snapshot::load_with_base(&archive, dest.as_deref(), &base)
                .await
                .map_err(FfiError::from)?;
            Ok(snapshot_handle_json(&h).to_string())
        }))
    })
}

/// Import an archive with group selection without changing the existing import ABI.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_snapshot_import_with_options(
    cancel_id: u64,
    archive: *const c_char,
    opts_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let archive = PathBuf::from(unsafe { cstr(archive) }?);
        let opts_raw = unsafe { cstr(opts_json) }?;
        let opts: SnapshotLoadOptsJson = serde_json::from_str(&opts_raw)
            .map_err(|error| FfiError::invalid_argument(error.to_string()))?;
        Ok(Box::pin(async move {
            let h = Snapshot::load_with_options(
                &archive,
                microsandbox::snapshot::LoadOpts {
                    dest: opts.dest,
                    base: opts.base,
                    group: opts.group,
                    set_head: opts.set_head,
                    maximum_disk_bytes: opts.maximum_disk_bytes,
                },
            )
            .await
            .map_err(FfiError::from)?;
            Ok(snapshot_handle_json(&h).to_string())
        }))
    })
}

/// Import archives together with dependencies resolved within the batch and destination group.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_snapshot_import_many(
    cancel_id: u64,
    archives_json: *const c_char,
    opts_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let archives_raw = unsafe { cstr(archives_json) }?;
        let archives: Vec<PathBuf> = serde_json::from_str(&archives_raw)
            .map_err(|error| FfiError::invalid_argument(error.to_string()))?;
        let opts_raw = unsafe { cstr(opts_json) }?;
        let opts: SnapshotLoadOptsJson = serde_json::from_str(&opts_raw)
            .map_err(|error| FfiError::invalid_argument(error.to_string()))?;
        Ok(Box::pin(async move {
            let handles = Snapshot::load_many(
                &archives,
                microsandbox::snapshot::LoadOpts {
                    dest: opts.dest,
                    base: opts.base,
                    group: opts.group,
                    set_head: opts.set_head,
                    maximum_disk_bytes: opts.maximum_disk_bytes,
                },
            )
            .await
            .map_err(FfiError::from)?;
            let values = handles.iter().map(snapshot_handle_json).collect::<Vec<_>>();
            Ok(serde_json::Value::Array(values).to_string())
        }))
    })
}

/// Read a group head, or select a `group:member` as its head.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_snapshot_group_head(
    cancel_id: u64,
    selector: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let selector = unsafe { cstr(selector) }?;
        Ok(Box::pin(async move {
            let update = microsandbox::context::configured_context()
                .snapshot_ops()
                .group_head_selector(&selector)
                .await
                .map_err(FfiError::from)?;
            serde_json::to_string(&update)
                .map_err(|error| FfiError::invalid_argument(error.to_string()))
        }))
    })
}

// ---------------------------------------------------------------------------
// Filesystem streaming — FsReadStream / FsWriteSink
// ---------------------------------------------------------------------------

static NEXT_FS_READ_HANDLE: AtomicU64 = AtomicU64::new(1);
static NEXT_FS_WRITE_HANDLE: AtomicU64 = AtomicU64::new(1);

type FsReadEntry = std::sync::Arc<tokio::sync::Mutex<FsReadStream>>;
type FsWriteEntry = std::sync::Arc<tokio::sync::Mutex<Option<FsWriteSink>>>;

fn fs_read_registry() -> &'static RwLock<HashMap<Handle, FsReadEntry>> {
    static REG: OnceLock<RwLock<HashMap<Handle, FsReadEntry>>> = OnceLock::new();
    REG.get_or_init(|| RwLock::new(HashMap::new()))
}

fn fs_write_registry() -> &'static RwLock<HashMap<Handle, FsWriteEntry>> {
    static REG: OnceLock<RwLock<HashMap<Handle, FsWriteEntry>>> = OnceLock::new();
    REG.get_or_init(|| RwLock::new(HashMap::new()))
}

fn register_fs_read(stream: FsReadStream) -> Result<Handle, FfiError> {
    let h = NEXT_FS_READ_HANDLE.fetch_add(1, Ordering::Relaxed);
    fs_read_registry()
        .write()
        .map_err(|_| FfiError::internal("fs_read registry poisoned"))?
        .insert(h, std::sync::Arc::new(tokio::sync::Mutex::new(stream)));
    Ok(h)
}

fn get_fs_read(handle: Handle) -> Result<FsReadEntry, FfiError> {
    fs_read_registry()
        .read()
        .map_err(|_| FfiError::internal("fs_read registry poisoned"))?
        .get(&handle)
        .cloned()
        .ok_or_else(|| FfiError::invalid_handle(handle))
}

fn remove_fs_read(handle: Handle) -> Option<FsReadEntry> {
    fs_read_registry()
        .write()
        .ok()
        .and_then(|mut r| r.remove(&handle))
}

fn register_fs_write(sink: FsWriteSink) -> Result<Handle, FfiError> {
    let h = NEXT_FS_WRITE_HANDLE.fetch_add(1, Ordering::Relaxed);
    fs_write_registry()
        .write()
        .map_err(|_| FfiError::internal("fs_write registry poisoned"))?
        .insert(h, std::sync::Arc::new(tokio::sync::Mutex::new(Some(sink))));
    Ok(h)
}

fn get_fs_write(handle: Handle) -> Result<FsWriteEntry, FfiError> {
    fs_write_registry()
        .read()
        .map_err(|_| FfiError::internal("fs_write registry poisoned"))?
        .get(&handle)
        .cloned()
        .ok_or_else(|| FfiError::invalid_handle(handle))
}

fn remove_fs_write(handle: Handle) {
    let _ = fs_write_registry().write().map(|mut r| r.remove(&handle));
}

/// Open a streaming read from a guest file.
/// Returns `{"stream_handle":<u64>}`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_fs_read_stream(
    cancel_id: u64,
    handle: Handle,
    path: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        let path_str = unsafe { cstr(path) }?.to_owned();
        Ok(Box::pin(async move {
            let stream = sb
                .fs()
                .read_stream(&path_str)
                .await
                .map_err(FfiError::from)?;
            let sh = register_fs_read(stream)?;
            Ok(format!(r#"{{"stream_handle":{sh}}}"#))
        }))
    })
}

/// Receive the next chunk from a read stream.
/// Returns `{"done":true}` at EOF, or `{"chunk_b64":"..."}` with data.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_fs_read_stream_recv(
    cancel_id: u64,
    stream_handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    let result: Result<(), FfiError> = (|| -> Result<(), FfiError> {
        let token = lookup_cancel_token(cancel_id)?;
        let entry = get_fs_read(stream_handle)?;
        let mut stream = entry
            .try_lock()
            .map_err(|_| FfiError::internal("fs_read stream mutex busy"))?;
        let json = rt().block_on(async {
            tokio::select! {
                r = stream.recv() => {
                    match r.map_err(FfiError::from)? {
                        None => Ok(r#"{"done":true}"#.to_string()),
                        Some(chunk) => {
                            let b64 = base64::engine::general_purpose::STANDARD.encode(&chunk);
                            Ok(format!(r#"{{"chunk_b64":"{b64}"}}"#))
                        }
                    }
                },
                _ = token.cancelled() => Err(FfiError::new(error_kind::CANCELLED, "cancelled")),
            }
        })?;
        write_output(buf, buf_len, &json)
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

/// Close a read stream, cancelling guest work on the Tokio runtime.
///
/// Synchronous. Returns `{"ok":true}`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_fs_read_stream_close(
    stream_handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run(buf, buf_len, || {
        let Some(entry) = remove_fs_read(stream_handle) else {
            return Ok(r#"{"ok":true}"#.to_string());
        };
        rt().block_on(async {
            let mut stream = entry
                .try_lock()
                .map_err(|_| FfiError::internal("fs_read stream mutex busy"))?;
            stream.close().await.map_err(FfiError::from)
        })?;
        Ok(r#"{"ok":true}"#.to_string())
    })
}

/// Open a streaming write to a guest file.
/// Returns `{"stream_handle":<u64>}`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_fs_write_stream(
    cancel_id: u64,
    handle: Handle,
    path: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        let path_str = unsafe { cstr(path) }?.to_owned();
        Ok(Box::pin(async move {
            let sink = sb
                .fs()
                .write_stream(&path_str)
                .await
                .map_err(FfiError::from)?;
            let sh = register_fs_write(sink)?;
            Ok(format!(r#"{{"stream_handle":{sh}}}"#))
        }))
    })
}

/// Write a base64-encoded chunk to a write stream. Returns `{"ok":true}`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_fs_write_stream_write(
    cancel_id: u64,
    stream_handle: Handle,
    data_b64: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    let result: Result<(), FfiError> = (|| -> Result<(), FfiError> {
        let token = lookup_cancel_token(cancel_id)?;
        let data_str = unsafe { cstr(data_b64) }?;
        let data = base64::engine::general_purpose::STANDARD
            .decode(data_str.as_bytes())
            .map_err(|e| FfiError::invalid_argument(format!("base64 decode: {e}")))?;
        let entry = get_fs_write(stream_handle)?;
        let guard = entry
            .try_lock()
            .map_err(|_| FfiError::internal("fs_write stream mutex busy"))?;
        let sink = guard
            .as_ref()
            .ok_or_else(|| FfiError::internal("write stream already closed"))?;
        rt().block_on(async {
            tokio::select! {
                r = sink.write(&data) => r.map_err(FfiError::from),
                _ = token.cancelled() => Err(FfiError::new(error_kind::CANCELLED, "cancelled")),
            }
        })?;
        write_output(buf, buf_len, r#"{"ok":true}"#)
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

/// Close a write stream (sends EOF, waits for confirmation). Returns `{"ok":true}`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_fs_write_stream_close(
    cancel_id: u64,
    stream_handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    let result: Result<(), FfiError> = (|| -> Result<(), FfiError> {
        let token = lookup_cancel_token(cancel_id)?;
        let entry = get_fs_write(stream_handle)?;
        let mut guard = entry
            .try_lock()
            .map_err(|_| FfiError::internal("fs_write stream mutex busy"))?;
        let sink = guard
            .take()
            .ok_or_else(|| FfiError::internal("write stream already closed"))?;
        drop(guard);
        remove_fs_write(stream_handle);
        rt().block_on(async {
            tokio::select! {
                r = sink.close() => r.map_err(FfiError::from),
                _ = token.cancelled() => Err(FfiError::new(error_kind::CANCELLED, "cancelled")),
            }
        })?;
        write_output(buf, buf_len, r#"{"ok":true}"#)
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

// ---------------------------------------------------------------------------
// Agent client — raw protocol frames
// ---------------------------------------------------------------------------

async fn connect_agent_sandbox(
    name: &str,
    timeout_ms: u64,
) -> microsandbox::AgentClientResult<AgentBridge> {
    #[cfg(not(feature = "local"))]
    {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "local agent socket discovery is unavailable in the remote provider",
        )
        .into())
    }
    #[cfg(feature = "local")]
    {
        match agent_timeout(timeout_ms) {
            Some(timeout) => AgentBridge::connect_sandbox_with_timeout(name, timeout).await,
            None => AgentBridge::connect_sandbox(name).await,
        }
    }
}

async fn connect_agent_path(
    path: &str,
    timeout_ms: u64,
) -> microsandbox::AgentClientResult<AgentBridge> {
    match agent_timeout(timeout_ms) {
        Some(timeout) => AgentBridge::connect_path_with_timeout(path, timeout).await,
        None => AgentBridge::connect_path(path).await,
    }
}

fn agent_timeout(timeout_ms: u64) -> Option<Duration> {
    (timeout_ms > 0).then(|| Duration::from_millis(timeout_ms))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_agent_socket_path(
    name: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    #[cfg(not(feature = "local"))]
    {
        run(buf, buf_len, || {
            Err(FfiError::from(microsandbox::MicrosandboxError::local_only(
                microsandbox::Operation::AgentConnect,
            )))
        })
    }
    #[cfg(feature = "local")]
    {
        run(buf, buf_len, || {
            let name = unsafe { cstr(name) }?;
            let path = microsandbox::AgentClient::socket_path(&name)
                .map_err(FfiError::from)?
                .to_string_lossy()
                .into_owned();
            Ok(serde_json::json!({ "path": path }).to_string())
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_agent_open_sandbox(
    cancel_id: u64,
    name: *const c_char,
    timeout_ms: u64,
    out_handle: *mut Handle,
) -> *mut c_char {
    let result = (|| -> Result<(), FfiError> {
        if out_handle.is_null() {
            return Err(FfiError::invalid_argument("null output handle argument"));
        }
        let token = lookup_cancel_token(cancel_id)?;
        let name = unsafe { cstr(name) }?;
        let agent = rt().block_on(async {
            tokio::select! {
                r = connect_agent_sandbox(&name, timeout_ms) => r.map_err(agent_error),
                _ = token.cancelled() => Err(FfiError::new(error_kind::CANCELLED, "cancelled")),
            }
        })?;
        let handle = register_agent(agent)?;
        unsafe {
            *out_handle = handle;
        }
        Ok(())
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_agent_open_path(
    cancel_id: u64,
    path: *const c_char,
    timeout_ms: u64,
    out_handle: *mut Handle,
) -> *mut c_char {
    let result = (|| -> Result<(), FfiError> {
        if out_handle.is_null() {
            return Err(FfiError::invalid_argument("null output handle argument"));
        }
        let token = lookup_cancel_token(cancel_id)?;
        let path = unsafe { cstr(path) }?;
        let agent = rt().block_on(async {
            tokio::select! {
                r = connect_agent_path(&path, timeout_ms) => r.map_err(agent_error),
                _ = token.cancelled() => Err(FfiError::new(error_kind::CANCELLED, "cancelled")),
            }
        })?;
        let handle = register_agent(agent)?;
        unsafe {
            *out_handle = handle;
        }
        Ok(())
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_agent_request(
    cancel_id: u64,
    agent_handle: Handle,
    flags: c_uchar,
    body_ptr: *const c_uchar,
    body_len: usize,
    out_id: *mut u32,
    out_flags: *mut c_uchar,
    out_body_ptr: *mut *mut c_uchar,
    out_body_len: *mut usize,
) -> *mut c_char {
    let result = (|| -> Result<(), FfiError> {
        if out_id.is_null() || out_flags.is_null() {
            return Err(FfiError::invalid_argument("null frame output argument"));
        }
        let token = lookup_cancel_token(cancel_id)?;
        let agent = get_agent(agent_handle)?;
        let body = unsafe { bytes(body_ptr, body_len) }?;
        let frame = rt().block_on(async {
            tokio::select! {
                r = agent.request(flags, body) => r.map_err(agent_error),
                _ = token.cancelled() => Err(FfiError::new(error_kind::CANCELLED, "cancelled")),
            }
        })?;
        unsafe {
            *out_id = frame.id;
            *out_flags = frame.flags;
        }
        write_agent_bytes(frame.body, out_body_ptr, out_body_len)
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_agent_stream_open(
    cancel_id: u64,
    agent_handle: Handle,
    flags: c_uchar,
    body_ptr: *const c_uchar,
    body_len: usize,
    out_id: *mut u32,
    out_stream_handle: *mut Handle,
) -> *mut c_char {
    let result = (|| -> Result<(), FfiError> {
        if out_id.is_null() || out_stream_handle.is_null() {
            return Err(FfiError::invalid_argument("null stream output argument"));
        }
        let token = lookup_cancel_token(cancel_id)?;
        let agent = get_agent(agent_handle)?;
        let body = unsafe { bytes(body_ptr, body_len) }?;
        let (id, stream_handle) = rt().block_on(async {
            tokio::select! {
                r = agent.stream_open(flags, body) => r.map_err(agent_error),
                _ = token.cancelled() => Err(FfiError::new(error_kind::CANCELLED, "cancelled")),
            }
        })?;
        unsafe {
            *out_id = id;
            *out_stream_handle = stream_handle;
        }
        Ok(())
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_agent_stream_next(
    cancel_id: u64,
    agent_handle: Handle,
    stream_handle: Handle,
    out_present: *mut bool,
    out_id: *mut u32,
    out_flags: *mut c_uchar,
    out_body_ptr: *mut *mut c_uchar,
    out_body_len: *mut usize,
) -> *mut c_char {
    let result = (|| -> Result<(), FfiError> {
        if out_present.is_null() || out_id.is_null() || out_flags.is_null() {
            return Err(FfiError::invalid_argument("null frame output argument"));
        }
        let token = lookup_cancel_token(cancel_id)?;
        let agent = get_agent(agent_handle)?;
        let frame = rt().block_on(async {
            tokio::select! {
                r = agent.stream_next(stream_handle) => r.map_err(agent_error),
                _ = token.cancelled() => Err(FfiError::new(error_kind::CANCELLED, "cancelled")),
            }
        })?;
        match frame {
            Some(frame) => {
                unsafe {
                    *out_present = true;
                    *out_id = frame.id;
                    *out_flags = frame.flags;
                }
                write_agent_bytes(frame.body, out_body_ptr, out_body_len)
            }
            None => {
                unsafe {
                    *out_present = false;
                    *out_id = 0;
                    *out_flags = 0;
                }
                write_agent_bytes(Vec::new(), out_body_ptr, out_body_len)
            }
        }
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_agent_stream_close(
    cancel_id: u64,
    agent_handle: Handle,
    stream_handle: Handle,
) -> *mut c_char {
    let result = (|| -> Result<(), FfiError> {
        let token = lookup_cancel_token(cancel_id)?;
        let agent = get_agent(agent_handle)?;
        rt().block_on(async {
            tokio::select! {
                _ = agent.stream_close(stream_handle) => Ok(()),
                _ = token.cancelled() => Err(FfiError::new(error_kind::CANCELLED, "cancelled")),
            }
        })
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_agent_send(
    cancel_id: u64,
    agent_handle: Handle,
    id: u32,
    flags: c_uchar,
    body_ptr: *const c_uchar,
    body_len: usize,
) -> *mut c_char {
    let result = (|| -> Result<(), FfiError> {
        let token = lookup_cancel_token(cancel_id)?;
        let agent = get_agent(agent_handle)?;
        let body = unsafe { bytes(body_ptr, body_len) }?;
        rt().block_on(async {
            tokio::select! {
                r = agent.send(id, flags, body) => r.map_err(agent_error),
                _ = token.cancelled() => Err(FfiError::new(error_kind::CANCELLED, "cancelled")),
            }
        })
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_agent_ready_bytes(
    agent_handle: Handle,
    out_body_ptr: *mut *mut c_uchar,
    out_body_len: *mut usize,
) -> *mut c_char {
    match get_agent(agent_handle).and_then(|agent| {
        let body = agent.ready_bytes().map_err(agent_error)?;
        write_agent_bytes(body, out_body_ptr, out_body_len)
    }) {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_agent_close(cancel_id: u64, agent_handle: Handle) -> *mut c_char {
    let result = (|| -> Result<(), FfiError> {
        let token = lookup_cancel_token(cancel_id)?;
        let agent =
            remove_agent(agent_handle)?.ok_or_else(|| FfiError::invalid_handle(agent_handle))?;
        rt().block_on(async {
            tokio::select! {
                _ = agent.close() => Ok(()),
                _ = token.cancelled() => Err(FfiError::new(error_kind::CANCELLED, "cancelled")),
            }
        })
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_agent_free_bytes(ptr: *mut c_uchar, len: usize) {
    if ptr.is_null() {
        return;
    }
    let slice = std::ptr::slice_from_raw_parts_mut(ptr, len);
    unsafe {
        drop(Box::from_raw(slice));
    }
}

// ---------------------------------------------------------------------------
// Attach / AttachShell — interactive PTY sessions
//
// These block the calling thread until the guest process exits.
// opts_json is `{"args":[...],"cwd":...,"user":...,"env":{...},"detach_keys":...}`
// (all fields optional).
// Returns `{"exit_code":<int>}`.
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct AttachOpts {
    #[serde(default)]
    args: Vec<String>,
    cwd: Option<String>,
    user: Option<String>,
    #[serde(default)]
    env: HashMap<String, String>,
    detach_keys: Option<String>,
    #[serde(default)]
    rlimits: Vec<crate::rlimit::GoRlimit>,
}

/// Attach to a sandbox with an interactive PTY session.
/// Returns `{"exit_code":<int>}` when the process exits.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_attach(
    cancel_id: u64,
    handle: Handle,
    cmd: *const c_char,
    opts_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    let result: Result<(), FfiError> = (|| -> Result<(), FfiError> {
        let token = lookup_cancel_token(cancel_id)?;
        let sb = get(handle)?;
        let cmd_str = unsafe { cstr(cmd) }?.to_owned();
        let opts: AttachOpts = if opts_json.is_null() {
            AttachOpts::default()
        } else {
            let s = unsafe { cstr(opts_json) }?;
            serde_json::from_str(&s)
                .map_err(|e| FfiError::invalid_argument(format!("attach opts: {e}")))?
        };
        let rlimits = opts
            .rlimits
            .into_iter()
            .map(Rlimit::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        let exit_code = rt().block_on(async {
            tokio::select! {
                r = sb.attach_with(&cmd_str, |mut b| {
                    b = b.args(opts.args);
                    b = b.rlimits(rlimits);
                    if let Some(cwd) = opts.cwd {
                        b = b.cwd(cwd);
                    }
                    if let Some(user) = opts.user {
                        b = b.user(user);
                    }
                    b = b.envs(opts.env);
                    if let Some(keys) = opts.detach_keys {
                        b = b.detach_keys(keys);
                    }
                    b
                }) => r.map_err(FfiError::from),
                _ = token.cancelled() => Err(FfiError::new(error_kind::CANCELLED, "cancelled")),
            }
        })?;
        let out = format!(r#"{{"exit_code":{exit_code}}}"#);
        write_output(buf, buf_len, &out)
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

/// Attach to the sandbox's effective OCI entrypoint and CMD.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_attach_default(
    cancel_id: u64,
    handle: Handle,
    opts_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    let result: Result<(), FfiError> = (|| -> Result<(), FfiError> {
        let token = lookup_cancel_token(cancel_id)?;
        let sb = get(handle)?;
        let opts: AttachOpts = if opts_json.is_null() {
            AttachOpts::default()
        } else {
            let value = unsafe { cstr(opts_json) }?;
            serde_json::from_str(&value)
                .map_err(|e| FfiError::invalid_argument(format!("attach opts: {e}")))?
        };
        let rlimits = opts
            .rlimits
            .into_iter()
            .map(Rlimit::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        let exit_code = rt().block_on(async {
            tokio::select! {
                result = sb.attach_default_with(|mut builder| {
                    builder = builder.args(opts.args);
                    builder = builder.rlimits(rlimits);
                    if let Some(cwd) = opts.cwd {
                        builder = builder.cwd(cwd);
                    }
                    if let Some(user) = opts.user {
                        builder = builder.user(user);
                    }
                    builder = builder.envs(opts.env);
                    if let Some(keys) = opts.detach_keys {
                        builder = builder.detach_keys(keys);
                    }
                    builder
                }) => result.map_err(FfiError::from),
                _ = token.cancelled() => Err(FfiError::new(error_kind::CANCELLED, "cancelled")),
            }
        })?;
        write_output(buf, buf_len, &format!(r#"{{"exit_code":{exit_code}}}"#))
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(error) => err_ptr(error),
    }
}

/// Attach to the sandbox's default shell.
/// Returns `{"exit_code":<int>}` when the shell exits.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_attach_shell(
    cancel_id: u64,
    handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    let result: Result<(), FfiError> = (|| -> Result<(), FfiError> {
        let token = lookup_cancel_token(cancel_id)?;
        let sb = get(handle)?;
        let exit_code = rt().block_on(async {
            tokio::select! {
                r = sb.attach_shell() => r.map_err(FfiError::from),
                _ = token.cancelled() => Err(FfiError::new(error_kind::CANCELLED, "cancelled")),
            }
        })?;
        let out = format!(r#"{{"exit_code":{exit_code}}}"#);
        write_output(buf, buf_len, &out)
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

// ---------------------------------------------------------------------------
// Private helpers
// ---------------------------------------------------------------------------

fn agent_error(err: microsandbox::AgentClientError) -> FfiError {
    FfiError::from(MicrosandboxError::AgentClient(err))
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use microsandbox::{MicrosandboxError, RestoreKind};

    use super::FfiError;

    #[tokio::test]
    async fn closing_idle_event_stream_wakes_blocked_ffi_read_and_stops_driver() {
        use std::ffi::CStr;
        use std::time::Duration;

        use tokio::sync::mpsc;
        use tokio::time::timeout;
        use tokio_stream::wrappers::ReceiverStream;

        use super::{
            LogStreamRecord, cancel_trigger, get_log_stream, msb_cancel_alloc, msb_free_string,
            msb_log_close, msb_log_recv, start_log_stream_from_stream,
        };

        let (source, events) = mpsc::channel(1);
        let handle = start_log_stream_from_stream(ReceiverStream::new(events), |event| {
            LogStreamRecord::Event(Box::new(event))
        })
        .unwrap_or_else(|error| panic!("start event stream: {}", error.message));
        let entry = get_log_stream(handle)
            .unwrap_or_else(|error| panic!("look up event stream: {}", error.message));
        let cancel_id = unsafe { msb_cancel_alloc() };
        let mut read = tokio::task::spawn_blocking(move || {
            let mut output = [0; 128];
            let error =
                unsafe { msb_log_recv(cancel_id, handle, output.as_mut_ptr(), output.len()) };
            if !error.is_null() {
                let error_message = unsafe { CStr::from_ptr(error) }
                    .to_string_lossy()
                    .into_owned();
                unsafe { msb_free_string(error) };
                panic!("recv failed: {error_message}");
            }
            output
        });

        let limit = Duration::from_secs(2);
        let waiting = timeout(limit, async {
            while entry.receiver.try_lock().is_ok() {
                tokio::task::yield_now().await;
            }
        })
        .await;
        let mut output = [0; 128];
        let error = unsafe { msb_log_close(handle, output.as_mut_ptr(), output.len()) };
        let response = timeout(limit, &mut read).await;
        if response.is_err() {
            cancel_trigger(cancel_id);
            let _ = read.await;
        }

        assert!(error.is_null());
        waiting.expect("the FFI read must be waiting before close");
        let response = response.expect("close must wake the read").unwrap();
        let json = CStr::from_bytes_until_nul(&response).unwrap();
        assert_eq!(json.to_bytes(), br#"{"done":true}"#);
        timeout(limit, source.closed())
            .await
            .expect("close must stop the driver even while a reader holds the entry");
        assert!(get_log_stream(handle).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn worker_write_to_closed_socket_survives_sigpipe() {
        // Rust executables already ignore SIGPIPE, so an EPIPE write alone
        // proves nothing about the on_thread_start hook. Assert both that
        // the runtime's workers block SIGPIPE (the contract a Go host needs)
        // and that the failing write surfaces as EPIPE. Without the hook the
        // Go host would die with exit status 141 instead.
        let blocked = super::rt()
            .spawn(async {
                unsafe {
                    let mut set: libc::sigset_t = std::mem::zeroed();
                    assert_eq!(libc::sigemptyset(&mut set), 0);
                    assert_eq!(libc::pthread_sigmask(libc::SIG_BLOCK, &set, &mut set), 0);
                    libc::sigismember(&set, libc::SIGPIPE) == 1
                }
            })
            .await
            .unwrap();
        assert!(
            blocked,
            "runtime workers must block SIGPIPE for the Go host's disposition"
        );

        let (written, error) = super::rt()
            .spawn(async {
                unsafe {
                    let mut fds = [0i32; 2];
                    assert_eq!(
                        libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()),
                        0
                    );
                    assert_eq!(libc::close(fds[1]), 0);
                    let payload = b"x";
                    let iov = libc::iovec {
                        iov_base: payload.as_ptr() as *mut std::ffi::c_void,
                        iov_len: payload.len(),
                    };
                    let written = libc::writev(fds[0], &iov, 1);
                    let error = std::io::Error::last_os_error();
                    assert_eq!(libc::close(fds[0]), 0);
                    (written, error)
                }
            })
            .await
            .unwrap();
        assert_eq!(written, -1);
        assert_eq!(error.raw_os_error(), Some(libc::EPIPE));
    }

    #[cfg(all(windows, feature = "local"))]
    #[test]
    fn creation_validation_fits_windows_caller_stack() {
        // An invalid image reaches the real creation path without launching a VM or pulling
        // an image. Match the CGO thread's stack, rather than Rust's larger test-thread stack.
        std::thread::Builder::new()
            .stack_size(1024 * 1024)
            .spawn(|| {
                let mut output = [0u8; 4096];
                let error = unsafe {
                    super::msb_sandbox_create(
                        super::msb_cancel_alloc(),
                        c"small-stack-validation".as_ptr(),
                        c"{\"image\":\"not a valid image reference\"}".as_ptr(),
                        false,
                        output.as_mut_ptr(),
                        output.len(),
                    )
                };
                assert!(!error.is_null());
                // This pointer is allocated by the FFI and released after copying its payload.
                let message = unsafe { std::ffi::CStr::from_ptr(error) }
                    .to_str()
                    .unwrap()
                    .to_owned();
                unsafe { super::msb_free_string(error) };
                let result: serde_json::Value = serde_json::from_str(&message).unwrap();
                assert_eq!(result["kind"], super::error_kind::INVALID_CONFIG);
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn cancelled_worker_drops_operation_before_ffi_returns() {
        struct OperationGuard(std::sync::Arc<std::sync::atomic::AtomicBool>);
        impl Drop for OperationGuard {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }

        let dropped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let guard = OperationGuard(dropped.clone());
        let id = unsafe { super::msb_cancel_alloc() };
        let token =
            super::lookup_cancel_token(id).unwrap_or_else(|error| panic!("{}", error.message));
        let mut output = [0u8; 4096];
        let error = super::run_c(id, output.as_mut_ptr(), output.len(), || {
            Ok(Box::pin(async move {
                let _guard = guard;
                // Cancel only after polling has begun. run_c must join the cancelled task,
                // not return while a detached worker still holds operation resources.
                token.cancel();
                std::future::pending::<Result<String, FfiError>>().await
            }))
        });

        assert!(!error.is_null());
        let message = unsafe { std::ffi::CStr::from_ptr(error) }
            .to_str()
            .unwrap()
            .to_owned();
        unsafe { super::msb_free_string(error) };
        let result: serde_json::Value = serde_json::from_str(&message).unwrap();
        assert_eq!(result["kind"], super::error_kind::CANCELLED);
        assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
        assert!(super::lookup_cancel_token(id).is_err());
    }

    #[test]
    fn missing_restore_bindings_keep_the_invalid_config_kind() {
        let error = MicrosandboxError::MissingRestoreBindings {
            missing: vec!["mount /data".into()],
            restore: RestoreKind::Disk,
        };
        let message = error.to_string();

        let ffi = FfiError::from(error);

        assert_eq!(ffi.kind, super::error_kind::INVALID_CONFIG);
        assert_eq!(ffi.message, message);
    }

    #[test]
    fn modification_not_confirmed_preserves_ffi_kind_and_message() {
        let error = MicrosandboxError::ModificationNotConfirmed {
            cause: "the running sandbox does not hold the secret".into(),
        };

        let ffi = FfiError::from(error);

        assert_eq!(ffi.kind, super::error_kind::MODIFICATION_NOT_CONFIRMED);
        assert_eq!(
            ffi.message,
            "the change did not complete as asked: the running sandbox does not hold the secret"
        );
    }

    #[test]
    fn tcp_network_aliases_are_exclusive() {
        for name in ["max_connections", "max_tcp_connections"] {
            let config: super::NetworkOpts = serde_json::from_value(serde_json::json!({
                name: 0, "max_udp_connections": 7
            }))
            .unwrap();
            assert_eq!(config.max_tcp_connections, Some(0));
            assert_eq!(config.max_udp_connections, Some(7));
        }
        assert!(
            serde_json::from_value::<super::NetworkOpts>(serde_json::json!({
                "max_connections": 0, "max_tcp_connections": 64
            }))
            .is_err()
        );
    }

    #[tokio::test]
    async fn network_accept_queue_size_reaches_the_sandbox_config() {
        let omitted: super::NetworkOpts = serde_json::from_value(serde_json::json!({})).unwrap();
        assert_eq!(omitted.tcp_accept_queue_size, None);

        let net: super::NetworkOpts = serde_json::from_value(serde_json::json!({
            "ports": {"8080": 80}, "tcp_accept_queue_size": 4096,
            "max_inbound_tcp_connections": 0
        }))
        .unwrap();
        let builder = microsandbox::Sandbox::builder("accept-queue").image("alpine");
        let Ok(builder) = super::apply_network(builder, &net) else {
            panic!("apply_network rejected a valid accept queue size");
        };
        let config = builder.build().await.unwrap();
        assert_eq!(config.spec.network.tcp_accept_queue_size, Some(4096));
        assert_eq!(config.spec.network.max_inbound_tcp_connections, Some(0));
    }

    fn interface_opts(value: serde_json::Value) -> super::InterfaceOverridesOpts {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn interface_identity_overrides_parse_identity_fields_only() {
        for mac in ["02:4d:53:42:00:01", "02-4D-53-42-00-01"] {
            let overrides =
                super::interface_identity_overrides(&interface_opts(serde_json::json!({
                    "mac": mac,
                    "mtu": 9000,
                    "ipv4_address": "172.16.0.5",
                    "ipv6_address": "fd42:6d73:62::5",
                    "ipv4_pool": "10.10.0.0/16",
                    "ipv6_pool": "fd42:6d73:62::/48"
                })))
                .expect("identity overrides");
            assert_eq!(overrides.mac, Some([0x02, 0x4d, 0x53, 0x42, 0x00, 0x01]));
            assert_eq!(overrides.mtu, Some(9000));
            assert_eq!(overrides.ipv4_address, Some("172.16.0.5".parse().unwrap()));
            assert_eq!(
                overrides.ipv6_address,
                Some("fd42:6d73:62::5".parse().unwrap())
            );
            assert_eq!(overrides.ipv4_pool, None);
            assert_eq!(overrides.ipv6_pool, None);
        }
    }

    #[test]
    fn interface_identity_overrides_accepts_ethernet_mtu_bounds() {
        for mtu in [68, 65535] {
            let overrides = super::interface_identity_overrides(&interface_opts(
                serde_json::json!({"mtu": mtu}),
            ))
            .expect("valid MTU");
            assert_eq!(overrides.mtu, Some(mtu));
        }
    }

    #[test]
    fn interface_identity_overrides_reject_invalid_fields() {
        for (field, value, needle) in [
            (
                "mac",
                serde_json::json!("0123.4567.89ab"),
                "network.interface.mac",
            ),
            (
                "mac",
                serde_json::json!("024d53420001"),
                "network.interface.mac",
            ),
            (
                "mac",
                serde_json::json!("02:4d:53:42:00"),
                "network.interface.mac",
            ),
            (
                "mac",
                serde_json::json!("02:4d-53:42:00:01"),
                "network.interface.mac",
            ),
            (
                "mac",
                serde_json::json!("02:4d:53:42:00:zz"),
                "network.interface.mac",
            ),
            (
                "mac",
                serde_json::json!("02:4d:53:42:00:01:02:03"),
                "network.interface.mac",
            ),
            ("mtu", serde_json::json!(0), "network.interface.mtu"),
            ("mtu", serde_json::json!(1), "network.interface.mtu"),
            ("mtu", serde_json::json!(67), "network.interface.mtu"),
            (
                "ipv4_address",
                serde_json::json!("fd42::1"),
                "network.interface.ipv4_address",
            ),
            (
                "ipv4_address",
                serde_json::json!("::ffff:172.16.0.5"),
                "network.interface.ipv4_address",
            ),
            (
                "ipv6_address",
                serde_json::json!("172.16.0.5"),
                "network.interface.ipv6_address",
            ),
            (
                "ipv6_address",
                serde_json::json!("::ffff:172.16.0.5"),
                "network.interface.ipv6_address",
            ),
            (
                "ipv6_address",
                serde_json::json!("fe80::1%eth0"),
                "network.interface.ipv6_address",
            ),
        ] {
            let err = super::interface_identity_overrides(&interface_opts(
                serde_json::json!({ field: value }),
            ))
            .unwrap_err();
            assert!(err.message.contains(needle), "{field}: {err:?}");
        }
    }

    #[test]
    fn effective_pools_selects_nested_flat_or_rejects_both() {
        let nested: super::NetworkOpts = serde_json::from_value(serde_json::json!({
            "interface": {"ipv4_pool": "10.10.0.0/16", "ipv6_pool": "fd42:6d73:62::/48"}
        }))
        .unwrap();
        assert_eq!(
            super::effective_pools(&nested).unwrap(),
            (
                Some("10.10.0.0/16".into()),
                Some("fd42:6d73:62::/48".into())
            )
        );

        let flat: super::NetworkOpts = serde_json::from_value(serde_json::json!({
            "ipv4_pool": "10.11.0.0/16"
        }))
        .unwrap();
        assert_eq!(
            super::effective_pools(&flat).unwrap(),
            (Some("10.11.0.0/16".into()), None)
        );
        assert_eq!(
            super::effective_pools(&super::NetworkOpts::default()).unwrap(),
            (None, None)
        );

        for (value, needle) in [
            (
                serde_json::json!({"ipv4_pool": "10.0.0.0/16", "interface": {"ipv4_pool": "10.0.0.0/16"}}),
                "network.ipv4_pool and network.interface.ipv4_pool are mutually exclusive",
            ),
            (
                serde_json::json!({"ipv6_pool": "fd42::/48", "interface": {"ipv6_pool": "fd42::/48"}}),
                "network.ipv6_pool and network.interface.ipv6_pool are mutually exclusive",
            ),
        ] {
            let net: super::NetworkOpts = serde_json::from_value(value).unwrap();
            let err = super::effective_pools(&net).unwrap_err();
            assert!(err.message.contains(needle), "{err:?}");
        }
    }

    #[tokio::test]
    async fn network_interface_overrides_reach_the_sandbox_config() {
        let net: super::NetworkOpts = serde_json::from_value(serde_json::json!({
            "interface": {
                "mac": "02:4d:53:42:00:01",
                "mtu": 9000,
                "ipv4_address": "10.88.0.2",
                "ipv6_address": "fd42:6d73:62::2",
                "ipv4_pool": "10.88.0.0/16",
                "ipv6_pool": "fd42:6d73:62::/48"
            }
        }))
        .unwrap();
        let builder = microsandbox::Sandbox::builder("interface").image("alpine");
        let builder = super::apply_network(builder, &net).expect("apply_network");
        let config = builder.build().await.unwrap();
        let iface = config.spec.network.interface.expect("interface");

        assert_eq!(iface.mac, Some([0x02, 0x4d, 0x53, 0x42, 0x00, 0x01]));
        assert_eq!(iface.mtu, Some(9000));
        assert_eq!(iface.ipv4_address, Some("10.88.0.2".parse().unwrap()));
        assert_eq!(iface.ipv6_address, Some("fd42:6d73:62::2".parse().unwrap()));
        assert_eq!(
            iface.ipv4_pool.map(|p| p.to_string()),
            Some("10.88.0.0/16".into())
        );
        assert_eq!(
            iface.ipv6_pool.map(|p| p.to_string()),
            Some("fd42:6d73:62::/48".into())
        );
    }

    #[tokio::test]
    async fn network_identity_overrides_keep_flat_pools() {
        let net: super::NetworkOpts = serde_json::from_value(serde_json::json!({
            "ipv4_pool": "10.90.0.0/16",
            "ipv6_pool": "fd42:6d73:99::/48",
            "interface": {
                "mac": "02:4d:53:42:00:01",
                "mtu": 1400,
                "ipv4_address": "10.90.0.2",
                "ipv6_address": "fd42:6d73:99::2"
            }
        }))
        .unwrap();
        let builder = microsandbox::Sandbox::builder("identity-pools").image("alpine");
        let builder = super::apply_network(builder, &net).expect("apply_network");
        let config = builder.build().await.unwrap();
        let iface = config.spec.network.interface.expect("interface");

        assert_eq!(iface.mac, Some([0x02, 0x4d, 0x53, 0x42, 0x00, 0x01]));
        assert_eq!(iface.mtu, Some(1400));
        assert_eq!(
            iface.ipv4_pool.map(|p| p.to_string()),
            Some("10.90.0.0/16".into())
        );
        assert_eq!(
            iface.ipv6_pool.map(|p| p.to_string()),
            Some("fd42:6d73:99::/48".into())
        );
    }

    #[tokio::test]
    async fn network_nested_pools_only_reach_the_sandbox_config() {
        let net: super::NetworkOpts = serde_json::from_value(serde_json::json!({
            "interface": {"ipv4_pool": "10.92.0.0/16", "ipv6_pool": "fd42:6d73:92::/48"}
        }))
        .unwrap();
        let builder = microsandbox::Sandbox::builder("nested-pools").image("alpine");
        let builder = super::apply_network(builder, &net).expect("apply_network");
        let config = builder.build().await.unwrap();
        let iface = config.spec.network.interface.expect("interface");

        assert!(iface.mac.is_none());
        assert!(iface.mtu.is_none());
        assert_eq!(
            iface.ipv4_pool.map(|p| p.to_string()),
            Some("10.92.0.0/16".into())
        );
        assert_eq!(
            iface.ipv6_pool.map(|p| p.to_string()),
            Some("fd42:6d73:92::/48".into())
        );
    }

    #[test]
    fn network_interface_opts_reject_unknown_fields() {
        assert!(
            serde_json::from_value::<super::NetworkOpts>(
                serde_json::json!({"interface": {"bogus": true}})
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<super::NetworkOpts>(
                serde_json::json!({"interface": {"mtu": "9000"}})
            )
            .is_err()
        );

        let flat: super::NetworkOpts =
            serde_json::from_value(serde_json::json!({"ipv4_pool": "10.93.0.0/16"})).unwrap();
        assert!(flat.interface.is_none());
        assert_eq!(flat.ipv4_pool.as_deref(), Some("10.93.0.0/16"));
    }

    #[test]
    fn network_opts_accept_historical_on_secret_violation_payload() {
        let net: super::NetworkOpts = serde_json::from_value(serde_json::json!({
            "ipv4_pool": "10.94.0.0/16",
            "strict": true,
            "trust_host_cas": true,
            "on_secret_violation": "block-and-terminate"
        }))
        .unwrap();

        assert_eq!(net.ipv4_pool.as_deref(), Some("10.94.0.0/16"));
        assert_eq!(net.strict, Some(true));
        assert_eq!(net.trust_host_cas, Some(true));
        assert!(net.secret_violation_action.is_none());
    }

    #[tokio::test]
    async fn network_interface_invalid_pool_prefix_errors_on_either_spelling() {
        for value in [
            serde_json::json!({"ipv4_pool": "10.0.0.0/31"}),
            serde_json::json!({"interface": {"ipv4_pool": "10.0.0.0/31"}}),
        ] {
            let net: super::NetworkOpts = serde_json::from_value(value).unwrap();
            let builder = microsandbox::Sandbox::builder("ipv4-pool-error").image("alpine");
            let builder = super::apply_network(builder, &net).expect("apply_network");
            let err = builder.build().await.unwrap_err().to_string();
            assert!(err.contains("invalid IPv4 pool"), "{err}");
            assert!(err.contains("prefix must be /30 or shorter"), "{err}");
        }
        for value in [
            serde_json::json!({"ipv6_pool": "fd42::/65"}),
            serde_json::json!({"interface": {"ipv6_pool": "fd42::/65"}}),
        ] {
            let net: super::NetworkOpts = serde_json::from_value(value).unwrap();
            let builder = microsandbox::Sandbox::builder("ipv6-pool-error").image("alpine");
            let builder = super::apply_network(builder, &net).expect("apply_network");
            let err = builder.build().await.unwrap_err().to_string();
            assert!(err.contains("invalid IPv6 pool"), "{err}");
            assert!(err.contains("prefix must be /64 or shorter"), "{err}");
        }
    }

    #[tokio::test]
    async fn explicit_header_disable_wins_over_header_fields() {
        // `substitute_in_header_fields` enables header substitution, so the
        // adapter must apply the explicit `headers` switch last. Otherwise a
        // caller that sets `headers=false` would silently re-enable it.
        let secret: super::SecretOpts = serde_json::from_value(serde_json::json!({
            "env_var": "TOKEN",
            "value": "synthetic",
            "allow": ["example.com"],
            "substitution": {"headers": false, "header_fields": ["authorization"], "query": true},
        }))
        .unwrap();
        let builder = microsandbox::Sandbox::builder("secret-headers").image("alpine");
        let Ok(builder) = super::apply_secret(builder, &secret) else {
            panic!("apply_secret rejected valid options");
        };
        // The explicit disable must win, so the now-inert allowlist is rejected
        // by validation. If the adapter re-enabled header substitution by
        // applying the list last, the config would build successfully instead.
        let error = builder.build().await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("header field substitutions require header substitution"),
            "{error}"
        );
    }

    use super::*;

    fn outbound_proxy(value: serde_json::Value) -> super::OutboundProxyOpts {
        serde_json::from_value(value).unwrap()
    }

    #[tokio::test]
    async fn http_connect_proxy_credentials_reach_the_sandbox_config() {
        let proxy = outbound_proxy(serde_json::json!({
            "protocol": "http_connect",
            "address": "127.0.0.1:3128",
            "username": "sandbox",
            "password_source": {"kind": "env", "var": "HTTP_CONNECT_PASSWORD"},
        }));
        let builder = microsandbox::Sandbox::builder("proxy-credentials").image("alpine");
        let Ok(builder) = super::apply_outbound_proxy(builder, proxy) else {
            panic!("apply_outbound_proxy rejected valid HTTP CONNECT credentials");
        };

        let config = builder.build().await.unwrap();
        let proxy = serde_json::to_value(config.spec.network.outbound_proxy).unwrap();

        assert_eq!(
            proxy,
            serde_json::json!({
                "protocol": "http_connect",
                "address": "127.0.0.1:3128",
                "credentials": {
                    "username": "sandbox",
                    "password": {"kind": "env", "var": "HTTP_CONNECT_PASSWORD"},
                },
            })
        );
    }

    #[tokio::test]
    async fn socks5_proxy_credentials_reach_the_sandbox_config() {
        let proxy = outbound_proxy(serde_json::json!({
            "protocol": "socks5",
            "address": "127.0.0.1:1080",
            "username": "sandbox",
            "password_source": {"kind": "env", "var": "SOCKS5_PASSWORD"},
        }));
        let builder = microsandbox::Sandbox::builder("proxy-credentials").image("alpine");
        let Ok(builder) = super::apply_outbound_proxy(builder, proxy) else {
            panic!("apply_outbound_proxy rejected valid SOCKS5 credentials");
        };

        let config = builder.build().await.unwrap();
        let proxy = serde_json::to_value(config.spec.network.outbound_proxy).unwrap();

        assert_eq!(
            proxy,
            serde_json::json!({
                "protocol": "socks5",
                "address": "127.0.0.1:1080",
                "credentials": {
                    "username": "sandbox",
                    "password": {"kind": "env", "var": "SOCKS5_PASSWORD"},
                },
            })
        );
    }

    #[test]
    fn http_connect_proxy_rejects_a_username_without_a_password_source() {
        // `buildFFIOutboundProxy` in the Go SDK cannot produce this payload, so the
        // guard is only reachable from a hand-built or older/foreign payload.
        let proxy = outbound_proxy(serde_json::json!({
            "protocol": "http_connect",
            "address": "127.0.0.1:3128",
            "username": "sandbox",
        }));
        let builder = microsandbox::Sandbox::builder("proxy-partial").image("alpine");

        let error = match super::apply_outbound_proxy(builder, proxy) {
            Ok(_) => panic!("partial HTTP CONNECT credentials were accepted"),
            Err(error) => error,
        };

        assert_eq!(error.kind, super::error_kind::INVALID_ARGUMENT);
        assert_eq!(
            error.message,
            "proxy username and password source must be provided together"
        );
    }

    #[test]
    fn http_connect_proxy_rejects_a_password_source_without_a_username() {
        let proxy = outbound_proxy(serde_json::json!({
            "protocol": "http_connect",
            "address": "127.0.0.1:3128",
            "password_source": {"kind": "env", "var": "HTTP_CONNECT_PASSWORD"},
        }));
        let builder = microsandbox::Sandbox::builder("proxy-partial").image("alpine");

        let error = match super::apply_outbound_proxy(builder, proxy) {
            Ok(_) => panic!("partial HTTP CONNECT credentials were accepted"),
            Err(error) => error,
        };

        assert_eq!(error.kind, super::error_kind::INVALID_ARGUMENT);
        assert_eq!(
            error.message,
            "proxy username and password source must be provided together"
        );
    }

    #[test]
    fn proxy_password_source_requires_a_usable_environment_variable() {
        for password_source in [
            serde_json::json!({"kind": "env"}),
            serde_json::json!({"kind": "env", "var": ""}),
        ] {
            let proxy = outbound_proxy(serde_json::json!({
                "protocol": "http_connect",
                "address": "127.0.0.1:3128",
                "username": "sandbox",
                "password_source": password_source,
            }));
            let builder = microsandbox::Sandbox::builder("proxy-password").image("alpine");

            let error = match super::apply_outbound_proxy(builder, proxy) {
                Ok(_) => panic!("unusable password source was accepted"),
                Err(error) => error,
            };

            assert_eq!(error.kind, super::error_kind::INVALID_ARGUMENT);
            assert_eq!(
                error.message,
                "proxy password source requires a non-empty host environment variable name"
            );
        }
    }

    #[test]
    fn socks4_proxy_rejects_credentials() {
        let proxy = outbound_proxy(serde_json::json!({
            "protocol": "socks4",
            "address": "127.0.0.1:1080",
            "username": "sandbox",
            "password_source": {"kind": "env", "var": "SOCKS5_PASSWORD"},
        }));
        let builder = microsandbox::Sandbox::builder("proxy-socks4").image("alpine");

        let error = match super::apply_outbound_proxy(builder, proxy) {
            Ok(_) => panic!("SOCKS4 credentials were accepted"),
            Err(error) => error,
        };

        assert_eq!(error.kind, super::error_kind::INVALID_ARGUMENT);
        assert_eq!(
            error.message,
            "credentials are only supported for SOCKS5 and HTTP CONNECT proxies"
        );
    }

    #[tokio::test]
    async fn bounded_stop_zero_does_not_poll_identity_lookup() {
        let polled = std::sync::atomic::AtomicBool::new(false);
        let error = stop_identified_with_timeout("worker", "local:42", Duration::ZERO, async {
            polled.store(true, Ordering::SeqCst);
            std::future::pending().await
        })
        .await
        .unwrap_err();

        assert!(!polled.load(Ordering::SeqCst));
        assert_eq!(error.kind, error_kind::STOP_TIMEOUT);
        assert!(error.message.contains("worker"));
        assert!(error.message.contains("local:42"));
        assert!(error.message.contains("0ns"));
    }

    #[tokio::test]
    async fn bounded_stop_deadline_includes_pending_identity_lookup() {
        struct DropProbe<'a>(&'a std::sync::atomic::AtomicBool);
        impl Drop for DropProbe<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let polled = std::sync::atomic::AtomicBool::new(false);
        let dropped = std::sync::atomic::AtomicBool::new(false);
        let timeout = Duration::from_millis(20);
        let error = tokio::time::timeout(
            Duration::from_secs(2),
            stop_identified_with_timeout("worker", "local:42", timeout, async {
                let _probe = DropProbe(&dropped);
                polled.store(true, Ordering::SeqCst);
                std::future::pending().await
            }),
        )
        .await
        .expect("pending catalog lookup escaped the stop deadline")
        .unwrap_err();

        assert!(polled.load(Ordering::SeqCst));
        assert!(dropped.load(Ordering::SeqCst));
        assert_eq!(error.kind, error_kind::STOP_TIMEOUT);
        assert!(error.message.contains("worker"));
        assert!(error.message.contains("local:42"));
        assert!(error.message.contains("20ms"));
    }

    #[tokio::test]
    async fn bounded_stop_preserves_identity_lookup_failure() {
        let error =
            stop_identified_with_timeout("worker", "local:42", Duration::from_secs(1), async {
                Err(FfiError::new(
                    error_kind::SANDBOX_REPLACED,
                    "identity changed",
                ))
            })
            .await
            .unwrap_err();

        assert_eq!(error.kind, error_kind::SANDBOX_REPLACED);
        assert_eq!(error.message, "identity changed");
    }

    #[test]
    fn graceful_stop_timeout_preserves_absent_zero_and_explicit_values() {
        let timeout = |has_timeout, millis| {
            graceful_stop_timeout(has_timeout, millis)
                .unwrap_or_else(|error| panic!("{}", error.message))
        };
        assert_eq!(timeout(0, 0), None);
        assert_eq!(timeout(0, u64::MAX), None);
        assert_eq!(timeout(1, 0), Some(Duration::ZERO));
        assert_eq!(timeout(1, 30_000), Some(Duration::from_secs(30)));
        assert_eq!(timeout(1, u64::MAX), Some(Duration::from_millis(u64::MAX)));
        assert!(graceful_stop_timeout(2, 0).is_err());
    }

    #[test]
    fn resize_timeout_maps_to_stable_kind_and_max_is_unbounded() {
        let error = FfiError::from(MicrosandboxError::ResizeTimeout {
            name: "worker".into(),
            timeout: Duration::from_secs(5),
            status: Vec::new(),
        });
        assert_eq!(error.kind, error_kind::RESIZE_TIMEOUT);
        assert!(error.message.contains("worker"));
        let payload: serde_json::Value = serde_json::from_str(&error.to_json()).unwrap();
        assert_eq!(payload["resize_status"], serde_json::json!([]));
        assert_eq!(resize::resize_wait_timeout(u64::MAX), None);
        assert_eq!(resize::resize_wait_timeout(0), Some(Duration::ZERO));
        assert_eq!(
            resize::resize_wait_timeout(1500),
            Some(Duration::from_millis(1500))
        );
        assert_eq!(
            resize::resize_status_json(Vec::new()).ok().as_deref(),
            Some("[]")
        );
    }

    #[test]
    fn resize_timeout_error_carries_last_status() {
        let status = microsandbox::sandbox::ResourceResizeStatus {
            resource: microsandbox::sandbox::ResourceKind::Cpus,
            requested: "4".into(),
            actual: "2".into(),
            enforced: "4".into(),
            state: microsandbox::sandbox::ResourceConvergenceState::Converging,
        };
        let error = FfiError::from(MicrosandboxError::ResizeTimeout {
            name: "worker".into(),
            timeout: Duration::from_secs(5),
            status: vec![status],
        });
        let payload: serde_json::Value = serde_json::from_str(&error.to_json()).unwrap();
        assert_eq!(payload["kind"], "resize_timeout");
        assert_eq!(payload["resize_status"][0]["resource"], "cpus");
        assert_eq!(payload["resize_status"][0]["actual"], "2");
        assert_eq!(payload["resize_status"][0]["state"], "converging");
        assert!(payload.get("recovery").is_none());
    }

    #[test]
    fn handle_identity_mismatch_reports_replacement() {
        assert!(resize::ensure_expected_identity("worker", "local:42", "local:42".into()).is_ok());
        let error =
            resize::ensure_expected_identity("worker", "local:42", "local:43".into()).unwrap_err();
        assert_eq!(error.kind, error_kind::SANDBOX_REPLACED);
        assert!(error.message.contains("worker"));
    }

    #[test]
    fn source_recovery_error_preserves_ffi_payload() {
        let error = MicrosandboxError::SnapshotSourceRecovery(Box::new(
            microsandbox::SnapshotSourceRecoveryError {
                source_sandbox: "team/source".into(),
                checkpoint_id: "checkpoint-1".into(),
                checkpoint_root: "sha256:root".into(),
                checkpoint_path: "/runtime/checkpoint".into(),
                artifact: Some(microsandbox::PublishedSnapshotArtifact {
                    kind: microsandbox::SnapshotArtifactKind::Archive,
                    path: "/saved.msb".into(),
                    snapshot_id: "snap_1".into(),
                    digest: "sha256:descriptor".into(),
                    head_update: None,
                }),
                detail: "thaw acknowledgement lost".into(),
                publication_error: None,
            },
        ));
        let message = error.to_string();
        let payload: serde_json::Value =
            serde_json::from_str(&FfiError::from(error).to_json()).unwrap();
        assert_eq!(payload["kind"], "snapshot_source_recovery");
        assert_eq!(payload["message"], message);
        assert_eq!(payload["recovery"]["checkpoint_id"], "checkpoint-1");
        assert_eq!(payload["recovery"]["artifact"]["kind"], "archive");
        assert_eq!(payload["recovery"]["artifact"]["path"], "/saved.msb");
        assert!(payload["recovery"]["publication_error"].is_null());
    }

    #[test]
    fn sandbox_create_opts_preserves_explicit_zero_oci_upper_size() {
        let opts: SandboxCreateOpts =
            serde_json::from_str(r#"{"image":"python:3.12","oci_upper_size_mib":0}"#).unwrap();

        assert_eq!(opts.oci_upper_size_mib, Some(0));
    }

    #[test]
    fn sandbox_create_opts_requests_anonymous_registry_auth() {
        let opts: SandboxCreateOpts =
            serde_json::from_str(r#"{"image":"ghcr.io/org/public","registry_anonymous":true}"#)
                .unwrap();
        assert!(matches!(
            requested_registry_auth(opts.registry_auth, opts.registry_anonymous),
            Ok(Some(RegistryAuth::Anonymous))
        ));

        let opts: SandboxCreateOpts =
            serde_json::from_str(r#"{"image":"ghcr.io/org/public"}"#).unwrap();
        assert!(matches!(
            requested_registry_auth(opts.registry_auth, opts.registry_anonymous),
            Ok(None)
        ));
    }

    #[test]
    fn anonymous_and_basic_registry_auth_are_exclusive() {
        let opts: SandboxCreateOpts = serde_json::from_str(
            r#"{"image":"ghcr.io/org/private","registry_anonymous":true,"registry_auth":{"username":"u","password":"p"}}"#,
        )
        .unwrap();
        assert!(requested_registry_auth(opts.registry_auth, opts.registry_anonymous).is_err());
    }

    #[test]
    fn sandbox_create_opts_distinguishes_absent_oci_upper_size() {
        let opts: SandboxCreateOpts = serde_json::from_str(r#"{"image":"python:3.12"}"#).unwrap();

        assert_eq!(opts.oci_upper_size_mib, None);
        assert!(opts.root_disk.is_none());
    }

    #[test]
    fn sandbox_create_opts_parses_structured_root_disk() {
        let opts: SandboxCreateOpts = serde_json::from_str(
            r#"{"image":"python:3.12","root_disk":{"kind":"tmpfs","size_mib":512}}"#,
        )
        .unwrap();

        let root_disk = opts.root_disk.expect("root_disk parsed");
        assert_eq!(root_disk.kind, "tmpfs");
        assert_eq!(root_disk.size_mib, Some(512));
        assert!(root_disk.path.is_none());
    }

    #[test]
    fn apply_root_disk_rejects_unknown_kind() {
        let builder = microsandbox::sandbox::SandboxBuilder::new("test").image("alpine");
        let opts = RootDiskOpts {
            kind: "floppy".to_string(),
            size_mib: None,
            path: None,
            format: None,
            fstype: None,
            clone: None,
        };

        let err = match apply_root_disk(builder, opts) {
            Ok(_) => panic!("unknown root disk kind should be rejected"),
            Err(err) => err,
        };

        assert!(
            err.message.contains("unknown root disk kind"),
            "got: {}",
            err.message
        );
    }

    #[test]
    fn apply_root_disk_rejects_disk_image_without_path() {
        let builder = microsandbox::sandbox::SandboxBuilder::new("test").image("alpine");
        let opts = RootDiskOpts {
            kind: "disk-image".to_string(),
            size_mib: None,
            path: None,
            format: None,
            fstype: None,
            clone: None,
        };

        let err = match apply_root_disk(builder, opts) {
            Ok(_) => panic!("disk-image root disk without path should be rejected"),
            Err(err) => err,
        };

        assert!(
            err.message.contains("requires path"),
            "got: {}",
            err.message
        );
    }

    #[test]
    fn apply_volume_rejects_size_on_non_tmpfs_or_named_provisioning() {
        let builder = microsandbox::sandbox::SandboxBuilder::new("test").image("alpine");
        let spec = MountSpec {
            bind: Some("/host/data".to_string()),
            size_mib: Some(64),
            ..Default::default()
        };

        let err = match apply_volume(builder, "/data", &spec) {
            Ok(_) => panic!("size_mib on bind mounts should be rejected"),
            Err(err) => err,
        };

        assert!(
            err.message.contains("size_mib is only valid"),
            "got: {}",
            err.message
        );
    }

    #[test]
    fn branch_many_request_carries_disk_volumes() {
        let request: BranchManyRequest = serde_json::from_str(
            r#"{"names":["a"],"volumes":{"/data":{"disk":"/images/seed.img","fstype":"ext4","readonly":true}}}"#,
        )
        .unwrap();
        assert_eq!(request.volumes.len(), 1);
        let mount = volume_mount("/data", &request.volumes["/data"])
            .unwrap_or_else(|error| panic!("{}", error.message));
        match mount.build().unwrap() {
            microsandbox::sandbox::VolumeMount::DiskImage {
                host,
                guest,
                fstype,
                options,
                ..
            } => {
                assert_eq!(host, std::path::Path::new("/images/seed.img"));
                assert_eq!(guest, "/data");
                assert_eq!(fstype.as_deref(), Some("ext4"));
                assert!(options.readonly);
            }
            _ => panic!("expected a disk mount"),
        }
        let plain: BranchManyRequest = serde_json::from_str(r#"{"names":["a"]}"#).unwrap();
        assert!(plain.volumes.is_empty());
    }

    #[test]
    fn owned_volume_wire_preserves_storage_and_flags() {
        let spec: MountSpec = serde_json::from_str(
            r#"{"owned":"disk","size_mib":10240,"noexec":true,"nosuid":true}"#,
        )
        .unwrap();
        let mount = volume_mount("/data", &spec)
            .unwrap_or_else(|error| panic!("{}", error.message))
            .build()
            .unwrap();
        let json = serde_json::to_value(mount).unwrap();
        assert_eq!(json["type"], "Owned");
        assert_eq!(json["options"]["noexec"], true);
        assert_eq!(json["options"]["nosuid"], true);
        assert!(json.get("name").is_none());
        assert!(json.get("host").is_none());
    }

    #[test]
    fn owned_volume_rejects_legacy_source_and_invalid_storage() {
        for payload in [
            r#"{"owned":"dir","named":"shared"}"#,
            r#"{"owned":"dir","bind":"/host"}"#,
            r#"{"owned":"dir","disk":"/host/disk.raw"}"#,
            r#"{"owned":"dir","format":"raw"}"#,
            r#"{"owned":"unknown"}"#,
        ] {
            let spec = serde_json::from_str(payload).unwrap();
            assert!(volume_mount("/data", &spec).is_err(), "{payload}");
        }
        for payload in [
            r#"{"owned":"disk"}"#,
            r#"{"owned":"disk","size_mib":0}"#,
            r#"{"owned":"dir","size_mib":64}"#,
            r#"{"owned":"disk","size_mib":64,"quota_mib":0}"#,
            r#"{"owned":"disk","size_mib":64,"override_uid":0,"override_gid":0}"#,
        ] {
            let spec = serde_json::from_str(payload).unwrap();
            assert!(
                volume_mount("/data", &spec)
                    .unwrap_or_else(|error| panic!("{}", error.message))
                    .build()
                    .is_err(),
                "{payload}"
            );
        }
    }

    #[test]
    fn parse_destination_bare_ipv4_becomes_cidr() {
        let destination =
            parse_destination(Some("1.1.1.1")).unwrap_or_else(|e| panic!("{}", e.message));

        match destination {
            microsandbox_network::policy::Destination::Cidr(cidr) => {
                assert_eq!(cidr.to_string(), "1.1.1.1/32");
            }
            other => panic!("expected CIDR destination, got {other:?}"),
        }
    }

    #[test]
    fn parse_destination_bare_ipv6_becomes_cidr() {
        let destination = parse_destination(Some("2001:4860:4860::8888"))
            .unwrap_or_else(|e| panic!("{}", e.message));

        match destination {
            microsandbox_network::policy::Destination::Cidr(cidr) => {
                assert_eq!(cidr.to_string(), "2001:4860:4860::8888/128");
            }
            other => panic!("expected CIDR destination, got {other:?}"),
        }
    }

    #[test]
    fn parse_destination_domain_stays_domain() {
        let destination =
            parse_destination(Some("GitHub.com.")).unwrap_or_else(|e| panic!("{}", e.message));

        match destination {
            microsandbox_network::policy::Destination::Domain(name) => {
                assert_eq!(name.as_str(), "github.com");
            }
            other => panic!("expected domain destination, got {other:?}"),
        }
    }

    #[test]
    fn sandbox_modify_opts_parses_secret_specs() {
        use microsandbox::sandbox::SecretSource;

        // Mirrors the wire shape emitted by the Go SDK's buildModifyRequestJSON.
        let opts = parse_sandbox_modify_opts(
            r#"{"patch":{"secrets":[
                {"name":"API_KEY","source":{"kind":"env","var":"HOST_API_KEY"},"placeholder":"$API_KEY","allowed_hosts":["api.example.com"]},
                {"name":"DB_PASS","source":{"kind":"store","reference":"vault://prod/db"}},
                {"name":"STRIPE_KEY","value":"sk_test_123"}
            ],"secrets_remove":["OLD"]}}"#,
        )
        .unwrap_or_else(|e| panic!("{}", e.message));

        let secrets = &opts.patch.secrets;
        assert_eq!(secrets.len(), 3);

        assert_eq!(secrets[0].name, "API_KEY");
        assert_eq!(
            secrets[0].source,
            Some(SecretSource::Env {
                var: "HOST_API_KEY".to_string()
            })
        );
        assert_eq!(secrets[0].placeholder.as_deref(), Some("$API_KEY"));
        assert_eq!(secrets[0].allowed_hosts, ["api.example.com"]);
        assert!(secrets[0].value.is_empty());

        assert_eq!(secrets[1].name, "DB_PASS");
        assert_eq!(
            secrets[1].source,
            Some(SecretSource::Store {
                reference: "vault://prod/db".to_string()
            })
        );

        assert_eq!(secrets[2].name, "STRIPE_KEY");
        assert!(secrets[2].source.is_none());
        assert!(*secrets[2].value == *"sk_test_123", "value mismatch");

        assert_eq!(opts.patch.secrets_remove, ["OLD"]);

        // Debug output of the patch must redact the raw secret material.
        let debug = format!("{:?}", opts.patch);
        assert!(!debug.contains("sk_test_123"), "debug output leaks value");
    }

    #[test]
    fn metrics_json_includes_timestamp() {
        let sample = microsandbox::sandbox::SandboxMetrics {
            cpu_percent: 0.0,
            vcpu_time_ns: 0,
            memory_bytes: 0,
            memory_available_bytes: None,
            memory_host_resident_bytes: None,
            memory_limit_bytes: 0,
            disk_read_bytes: 0,
            disk_write_bytes: 0,
            net_rx_bytes: 0,
            net_tx_bytes: 0,
            upper_used_bytes: None,
            upper_free_bytes: None,
            upper_host_allocated_bytes: None,
            uptime: std::time::Duration::ZERO,
            timestamp: chrono::DateTime::from_timestamp_millis(1_700_000_000_123).unwrap(),
        };

        let json = metrics_json(&sample);
        assert_eq!(json["timestamp_unix_ms"], 1_700_000_000_123i64);
    }

    #[test]
    fn sandbox_create_opts_parses_metrics_sampling() {
        let opts: SandboxCreateOpts = serde_json::from_str(
            r#"{"metrics_sample_interval_ms":2000,"disable_metrics_sample":true}"#,
        )
        .expect("decode create opts");
        assert_eq!(opts.metrics_sample_interval_ms, Some(2000));
        assert_eq!(opts.disable_metrics_sample, Some(true));
    }

    #[test]
    fn attach_opts_decodes_lowercase_rlimits() {
        let opts: AttachOpts =
            serde_json::from_str(r#"{"rlimits":[{"resource":"nofile","soft":64,"hard":128}]}"#)
                .expect("decode attach opts");
        assert_eq!(opts.rlimits.len(), 1);
        assert_eq!(opts.rlimits[0].resource, "nofile");
        assert_eq!(opts.rlimits[0].soft, 64);
    }

    #[test]
    fn attach_opts_rejects_unknown_fields() {
        assert!(serde_json::from_str::<AttachOpts>(r#"{"unknown_option":true}"#).is_err());
    }

    #[test]
    fn sandbox_create_opts_decodes_lowercase_rlimits() {
        let mut opts: SandboxCreateOpts = serde_json::from_str(
            r#"{"image":"alpine","rlimits":[{"resource":"nofile","soft":4096,"hard":4096}]}"#,
        )
        .expect("decode create opts");
        assert_eq!(opts.rlimits.len(), 1);
        assert_eq!(opts.rlimits[0].resource, "nofile");
        let limits = decode_go_rlimits(std::mem::take(&mut opts.rlimits))
            .unwrap_or_else(|error| panic!("{}", error.message));
        assert_eq!(limits.len(), 1);
        assert_eq!(limits[0].soft, 4096);
    }

    #[test]
    fn sandbox_create_opts_rejects_unknown_rlimit_resource() {
        let opts: SandboxCreateOpts =
            serde_json::from_str(r#"{"rlimits":[{"resource":"bogus","soft":1,"hard":2}]}"#)
                .expect("decode create opts");
        assert!(decode_go_rlimits(opts.rlimits).is_err());
    }

    #[test]
    fn image_prune_options_match_go_fixture() {
        let fixture =
            include_str!("../../../../packages/protocol-fixtures/go-image-prune-options.json");
        let parsed: super::ImagePruneOptionsRequest = serde_json::from_str(fixture).unwrap();

        assert!(parsed.dangling_only);
        assert!(parsed.cache_dir.is_none());

        let with_dir: super::ImagePruneOptionsRequest =
            serde_json::from_str(r#"{"dangling_only":false,"cache_dir":"/tmp/org-cache"}"#)
                .unwrap();
        assert!(!with_dir.dangling_only);
        assert_eq!(
            with_dir.cache_dir,
            Some(std::path::PathBuf::from("/tmp/org-cache"))
        );
    }

    #[test]
    fn image_prune_options_reject_unknown_fields() {
        assert!(
            serde_json::from_str::<super::ImagePruneOptionsRequest>(r#"{"danglingOnly":true}"#)
                .is_err()
        );
        assert!(
            serde_json::from_str::<super::ImagePruneOptionsRequest>(r#"{"keep_references":[]}"#)
                .is_err()
        );
    }
}
