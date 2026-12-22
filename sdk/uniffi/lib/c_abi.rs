//! Lightweight C-ABI surface over `sdk/rust` for `dart:ffi` (Flutter/Dart) so
//! Dart reuses the exact same `libmicrosandbox_uniffi` artifact with zero extra
//! binary size — including the full `BridgeContext` lifecycle client.

use std::ffi::{CStr, CString, c_char, c_void};
use std::ptr;
use std::sync::Arc;

use serde_json::{Value, json};

use crate::{
    NativeBridgeClient, NativeBridgeError, NativeBridgeTransport, build_sandbox_config_json,
    build_volume_config_json, ensure_runtime, has_cloud_runtime, has_local_runtime,
    is_runtime_installed, sdk_version, validate_network_policy_json, validate_sandbox_name,
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Host RPC callback passed from `dart:ffi` (`NativeCallable`) or C callers.
///
/// Must return a NUL-terminated UTF-8 JSON string (either raw JSON result or
/// `{"ok":false,"code":"...","message":"..."}`). If `free_reply` is non-null,
/// Rust invokes it immediately after copying the returned string.
pub type MsbFfiRpcCallback = extern "C" fn(
    user_data: *mut c_void,
    method: *const c_char,
    params_json: *const c_char,
) -> *mut c_char;

/// Optional destructor for strings returned by [`MsbFfiRpcCallback`].
pub type MsbFfiFreeCallback = extern "C" fn(ptr: *mut c_char);

struct CallbackTransport {
    callback: MsbFfiRpcCallback,
    free_reply: Option<MsbFfiFreeCallback>,
    user_data: usize,
}

/// Opaque handle returned to `dart:ffi` / C callers wrapping [`NativeBridgeClient`].
pub struct MsbFfiClient {
    inner: Arc<NativeBridgeClient>,
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl NativeBridgeTransport for CallbackTransport {
    fn call(&self, method: String, params_json: String) -> Result<String, NativeBridgeError> {
        let c_method = CString::new(method).map_err(|e| NativeBridgeError::InvalidConfig {
            detail: format!("method contains NUL byte: {e}"),
        })?;
        let c_params = CString::new(params_json).map_err(|e| NativeBridgeError::InvalidConfig {
            detail: format!("params JSON contains NUL byte: {e}"),
        })?;

        let raw = (self.callback)(
            self.user_data as *mut c_void,
            c_method.as_ptr(),
            c_params.as_ptr(),
        );
        if raw.is_null() {
            return Err(NativeBridgeError::Transport {
                detail: "host RPC callback returned null".to_owned(),
            });
        }

        let text = unsafe { CStr::from_ptr(raw) }
            .to_str()
            .map(str::to_owned)
            .map_err(|e| NativeBridgeError::Transport {
                detail: format!("host RPC callback returned invalid UTF-8: {e}"),
            });
        if let Some(free_fn) = self.free_reply {
            free_fn(raw);
        }
        let reply = text?;

        if let Ok(parsed) = serde_json::from_str::<Value>(&reply)
            && parsed.get("ok").and_then(Value::as_bool) == Some(false)
        {
            let code = parsed
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("TRANSPORT_ERROR");
            let detail = parsed
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("host RPC callback failed")
                .to_owned();
            return Err(match code {
                "INVALID_CONFIG" | "invalidConfig" => NativeBridgeError::InvalidConfig { detail },
                "NETWORK_BUILDER" | "networkBuilder" => {
                    NativeBridgeError::NetworkBuilder { detail }
                }
                "SANDBOX_NOT_FOUND" | "sandboxNotFound" => {
                    NativeBridgeError::SandboxNotFound { detail }
                }
                "SANDBOX_ALREADY_EXISTS" | "sandboxAlreadyExists" => {
                    NativeBridgeError::SandboxAlreadyExists { detail }
                }
                "SANDBOX_NOT_RUNNING" | "sandboxNotRunning" => {
                    NativeBridgeError::SandboxNotRunning { detail }
                }
                "VOLUME_NOT_FOUND" | "volumeNotFound" => {
                    NativeBridgeError::VolumeNotFound { detail }
                }
                "VOLUME_ALREADY_EXISTS" | "volumeAlreadyExists" => {
                    NativeBridgeError::VolumeAlreadyExists { detail }
                }
                "SNAPSHOT_NOT_FOUND" | "snapshotNotFound" => {
                    NativeBridgeError::SnapshotNotFound { detail }
                }
                "SNAPSHOT_ALREADY_EXISTS" | "snapshotAlreadyExists" => {
                    NativeBridgeError::SnapshotAlreadyExists { detail }
                }
                "UNSUPPORTED" | "unsupported" => NativeBridgeError::Unsupported { detail },
                "CONNECT_FAILED" | "connectFailed" => NativeBridgeError::ConnectFailed { detail },
                _ => NativeBridgeError::Transport { detail },
            });
        }

        Ok(reply)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions: Stateless Validation & Builders
//--------------------------------------------------------------------------------------------------

/// Return the compiled `sdk/rust` version string. Caller frees via [`msb_ffi_free_string`].
#[unsafe(no_mangle)]
pub extern "C" fn msb_ffi_version() -> *mut c_char {
    into_c_string(sdk_version())
}

/// Return 1 if this build includes the desktop local VM runtime (`local` feature), else 0.
#[unsafe(no_mangle)]
pub extern "C" fn msb_ffi_has_local_runtime() -> i32 {
    i32::from(has_local_runtime())
}

/// Return 1 if this build includes the Managed Cloud runtime (`cloud` feature), else 0.
#[unsafe(no_mangle)]
pub extern "C" fn msb_ffi_has_cloud_runtime() -> i32 {
    i32::from(has_cloud_runtime())
}

/// Return 1 if the local runtime is installed (or bundled on mobile), else 0.
#[unsafe(no_mangle)]
pub extern "C" fn msb_ffi_is_runtime_installed() -> i32 {
    i32::from(is_runtime_installed())
}

/// Ensure the local runtime is ready (reusing or installing `msb` on desktop; bundled on mobile).
#[unsafe(no_mangle)]
pub extern "C" fn msb_ffi_ensure_runtime() -> *mut c_char {
    result_envelope(ensure_runtime())
}

/// Create a desktop `LocalContext` client (`msb` + `vm` / `wasm`).
/// Returns null if the `local` feature is disabled or initialization fails.
///
/// # Safety
/// `options_json` may be null or a valid NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_new_local(
    options_json: *const c_char,
) -> *mut MsbFfiClient {
    unsafe { msb_ffi_client_new_local_with_error(options_json, ptr::null_mut()) }
}

/// Create a desktop `LocalContext` client, writing a JSON error envelope into
/// `*out_error` (caller frees via [`msb_ffi_free_string`]) when initialization fails.
///
/// # Safety
/// `options_json` may be null or a valid NUL-terminated UTF-8 string.
/// `out_error` may be null or a valid writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_new_local_with_error(
    options_json: *const c_char,
    out_error: *mut *mut c_char,
) -> *mut MsbFfiClient {
    if !out_error.is_null() {
        unsafe { *out_error = ptr::null_mut() };
    }
    let opts = match unsafe { read_optional_c_str(options_json, "options_json") } {
        Ok(opts) => opts,
        Err(msg) => {
            if !out_error.is_null() {
                unsafe { *out_error = err_envelope("INVALID_CONFIG", &msg) };
            }
            return ptr::null_mut();
        }
    };
    match NativeBridgeClient::new_local(opts) {
        Ok(inner) => Box::into_raw(Box::new(MsbFfiClient { inner })),
        Err(err) => {
            if !out_error.is_null() {
                unsafe { *out_error = err_envelope(err.code(), &err.to_string()) };
            }
            ptr::null_mut()
        }
    }
}

/// Create a Managed Cloud `RemoteContext` client.
/// Returns null if the `cloud` feature is disabled or initialization fails.
///
/// # Safety
/// `options_json` may be null or a valid NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_new_cloud(
    options_json: *const c_char,
) -> *mut MsbFfiClient {
    unsafe { msb_ffi_client_new_cloud_with_error(options_json, ptr::null_mut()) }
}

/// Create a Managed Cloud `RemoteContext` client, writing a JSON error envelope
/// into `*out_error` (caller frees via [`msb_ffi_free_string`]) when initialization fails.
///
/// # Safety
/// `options_json` may be null or a valid NUL-terminated UTF-8 string.
/// `out_error` may be null or a valid writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_new_cloud_with_error(
    options_json: *const c_char,
    out_error: *mut *mut c_char,
) -> *mut MsbFfiClient {
    if !out_error.is_null() {
        unsafe { *out_error = ptr::null_mut() };
    }
    let opts = match unsafe { read_optional_c_str(options_json, "options_json") } {
        Ok(opts) => opts,
        Err(msg) => {
            if !out_error.is_null() {
                unsafe { *out_error = err_envelope("INVALID_CONFIG", &msg) };
            }
            return ptr::null_mut();
        }
    };
    match NativeBridgeClient::new_cloud(opts) {
        Ok(inner) => Box::into_raw(Box::new(MsbFfiClient { inner })),
        Err(err) => {
            if !out_error.is_null() {
                unsafe { *out_error = err_envelope(err.code(), &err.to_string()) };
            }
            ptr::null_mut()
        }
    }
}

/// Validate a sandbox name. Returns JSON `{"ok":true}` or `{"ok":false,"code":...,"message":...}`.
///
/// # Safety
/// `name` must be a valid NUL-terminated UTF-8 string pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_validate_sandbox_name(name: *const c_char) -> *mut c_char {
    let Some(name_str) = (unsafe { read_c_str(name) }) else {
        return err_envelope(
            "INVALID_CONFIG",
            "sandbox name pointer was null or invalid UTF-8",
        );
    };
    match validate_sandbox_name(name_str) {
        Ok(()) => into_c_string(json!({ "ok": true }).to_string()),
        Err(err) => err_envelope(err.code(), &err.to_string()),
    }
}

/// Validate a portable `NetworkPolicy` JSON document using `microsandbox-network`.
///
/// # Safety
/// `policy_json` must be a valid NUL-terminated UTF-8 string pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_validate_network_policy(
    policy_json: *const c_char,
) -> *mut c_char {
    let Some(raw) = (unsafe { read_c_str(policy_json) }) else {
        return err_envelope(
            "INVALID_CONFIG",
            "policy_json pointer was null or invalid UTF-8",
        );
    };
    result_envelope(validate_network_policy_json(raw))
}

/// Validate and build a full `SandboxConfig` JSON through `sdk/rust`.
///
/// # Safety
/// `spec_json` must be a valid NUL-terminated UTF-8 string pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_build_sandbox_config(spec_json: *const c_char) -> *mut c_char {
    let Some(raw) = (unsafe { read_c_str(spec_json) }) else {
        return err_envelope(
            "INVALID_CONFIG",
            "spec_json pointer was null or invalid UTF-8",
        );
    };
    result_envelope(build_sandbox_config_json(raw))
}

/// Validate and build a `VolumeConfig` JSON through `sdk/rust`.
///
/// # Safety
/// `spec_json` must be a valid NUL-terminated UTF-8 string pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_build_volume_config(spec_json: *const c_char) -> *mut c_char {
    let Some(raw) = (unsafe { read_c_str(spec_json) }) else {
        return err_envelope(
            "INVALID_CONFIG",
            "spec_json pointer was null or invalid UTF-8",
        );
    };
    result_envelope(build_volume_config_json(raw))
}

//--------------------------------------------------------------------------------------------------
// Functions: BridgeContext Client Lifecycle
//--------------------------------------------------------------------------------------------------

/// Construct a Rust [`BridgeContext`](microsandbox::BridgeContext) client backed by
/// a C / `dart:ffi` host RPC callback. Free with [`msb_ffi_client_free`].
///
/// The callback is always invoked synchronously on the calling thread so
/// `dart:ffi` `NativeCallable.isolateLocal` callbacks stay isolate-affine.
///
/// # Safety
/// - `callback` and `user_data` must remain valid until all calls on the
///   returned client have completed AND [`msb_ffi_client_free`] has returned.
/// - Callers must synchronize teardown so no other thread holds or dereferences
///   the returned `*mut MsbFfiClient` while [`msb_ffi_client_free`] executes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_new(
    callback: MsbFfiRpcCallback,
    free_reply: Option<MsbFfiFreeCallback>,
    user_data: *mut c_void,
) -> *mut MsbFfiClient {
    let transport = Arc::new(CallbackTransport {
        callback,
        free_reply,
        user_data: user_data as usize,
    });
    match NativeBridgeClient::new_inline(transport) {
        Ok(inner) => Box::into_raw(Box::new(MsbFfiClient { inner })),
        Err(_) => ptr::null_mut(),
    }
}

/// Destroy an [`MsbFfiClient`] created by [`msb_ffi_client_new`].
///
/// # Safety
/// - `client` must be null or a pointer returned by [`msb_ffi_client_new`].
/// - No concurrent `msb_ffi_client_*` calls may still be executing on `client`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_free(client: *mut MsbFfiClient) {
    if !client.is_null() {
        let _ = unsafe { Box::from_raw(client) };
    }
}

/// Build, validate, and create a sandbox through `sdk/rust` `BridgeContext`.
///
/// # Safety
/// `client` and `spec_json` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_create_sandbox(
    client: *const MsbFfiClient,
    spec_json: *const c_char,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let Some(spec) = (unsafe { read_c_str(spec_json) }) else {
        return err_envelope(
            "INVALID_CONFIG",
            "spec_json pointer was null or invalid UTF-8",
        );
    };
    result_envelope(client.inner.create_sandbox(spec))
}

/// Look up a sandbox by name through `sdk/rust` `BridgeContext`.
///
/// # Safety
/// `client` and `name` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_get_sandbox(
    client: *const MsbFfiClient,
    name: *const c_char,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope("INVALID_CONFIG", "name pointer was null or invalid UTF-8");
    };
    result_envelope(client.inner.get_sandbox(name))
}

/// Release a retained per-handle sandbox token (`__msb_handle:...`).
///
/// # Safety
/// `client` and `handle_id` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_release_sandbox_handle(
    client: *const MsbFfiClient,
    handle_id: *const c_char,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let Some(handle_id) = (unsafe { read_c_str(handle_id) }) else {
        return err_envelope(
            "INVALID_CONFIG",
            "handle_id pointer was null or invalid UTF-8",
        );
    };
    client.inner.release_sandbox_handle(handle_id);
    unit_envelope(Ok(()))
}

/// List sandboxes through `sdk/rust` `BridgeContext`.
///
/// # Safety
/// `client` must be a valid non-null pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_list_sandboxes(client: *const MsbFfiClient) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    result_envelope(client.inner.list_sandboxes())
}

/// Start a stopped sandbox by name through `sdk/rust` `BridgeContext`.
///
/// # Safety
/// `client` and `name` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_start_sandbox(
    client: *const MsbFfiClient,
    name: *const c_char,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope("INVALID_CONFIG", "name pointer was null or invalid UTF-8");
    };
    result_envelope(client.inner.start_sandbox(name))
}

/// Stop a sandbox by name through `sdk/rust` `BridgeContext`.
///
/// # Safety
/// `client` and `name` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_stop_sandbox(
    client: *const MsbFfiClient,
    name: *const c_char,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope("INVALID_CONFIG", "name pointer was null or invalid UTF-8");
    };
    unit_envelope(client.inner.stop_sandbox(name))
}

/// Force-kill a sandbox by name through `sdk/rust` `BridgeContext`.
///
/// # Safety
/// `client` and `name` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_kill_sandbox(
    client: *const MsbFfiClient,
    name: *const c_char,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope("INVALID_CONFIG", "name pointer was null or invalid UTF-8");
    };
    unit_envelope(client.inner.kill_sandbox(name))
}

/// Remove a sandbox by name through `sdk/rust` `BridgeContext`.
///
/// # Safety
/// `client` and `name` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_remove_sandbox(
    client: *const MsbFfiClient,
    name: *const c_char,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope("INVALID_CONFIG", "name pointer was null or invalid UTF-8");
    };
    unit_envelope(client.inner.remove_sandbox(name))
}

/// Fetch live sandbox metrics through `sdk/rust` `BridgeContext`.
///
/// # Safety
/// `client` and `name` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_sandbox_metrics(
    client: *const MsbFfiClient,
    name: *const c_char,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope("INVALID_CONFIG", "name pointer was null or invalid UTF-8");
    };
    result_envelope(client.inner.sandbox_metrics(name))
}

/// Fetch sandbox logs through `sdk/rust` `BridgeContext`.
/// Pass `tail < 0` or `since_ms < 0` to omit those filters.
///
/// # Safety
/// `client` and `name` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_sandbox_logs(
    client: *const MsbFfiClient,
    name: *const c_char,
    tail: i32,
    since_ms: i64,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope("INVALID_CONFIG", "name pointer was null or invalid UTF-8");
    };
    let tail_opt = u32::try_from(tail).ok();
    let since_opt = if since_ms >= 0 { Some(since_ms) } else { None };
    result_envelope(client.inner.sandbox_logs(name, tail_opt, since_opt))
}

/// Validate and create a named volume through `sdk/rust` `BridgeContext`.
///
/// # Safety
/// `client` and `spec_json` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_create_volume(
    client: *const MsbFfiClient,
    spec_json: *const c_char,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let Some(spec) = (unsafe { read_c_str(spec_json) }) else {
        return err_envelope(
            "INVALID_CONFIG",
            "spec_json pointer was null or invalid UTF-8",
        );
    };
    result_envelope(client.inner.create_volume(spec))
}

/// Look up a named volume through `sdk/rust` `BridgeContext`.
///
/// # Safety
/// `client` and `name` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_get_volume(
    client: *const MsbFfiClient,
    name: *const c_char,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope("INVALID_CONFIG", "name pointer was null or invalid UTF-8");
    };
    result_envelope(client.inner.get_volume(name))
}

/// List named volumes through `sdk/rust` `BridgeContext`.
///
/// # Safety
/// `client` must be a valid non-null pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_list_volumes(client: *const MsbFfiClient) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    result_envelope(client.inner.list_volumes())
}

/// Remove a named volume through `sdk/rust`.
///
/// # Safety
/// `client` and `name` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_remove_volume(
    client: *const MsbFfiClient,
    name: *const c_char,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope("INVALID_CONFIG", "name pointer was null or invalid UTF-8");
    };
    unit_envelope(client.inner.remove_volume(name))
}

/// Stop and remove a sandbox through `sdk/rust`.
///
/// # Safety
/// `client` and `name` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_destroy_sandbox(
    client: *const MsbFfiClient,
    name: *const c_char,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope("INVALID_CONFIG", "name pointer was null or invalid UTF-8");
    };
    unit_envelope(client.inner.destroy_sandbox(name))
}

/// Execute a command inside a sandbox through `sdk/rust`.
///
/// # Safety
/// `client`, `name`, and `cmd` must be valid non-null pointers; `options_json` may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_exec_sandbox(
    client: *const MsbFfiClient,
    name: *const c_char,
    cmd: *const c_char,
    options_json: *const c_char,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope("INVALID_CONFIG", "name pointer was null or invalid UTF-8");
    };
    let Some(cmd) = (unsafe { read_c_str(cmd) }) else {
        return err_envelope("INVALID_CONFIG", "cmd pointer was null or invalid UTF-8");
    };
    let opts = match unsafe { read_optional_c_str(options_json, "options_json") } {
        Ok(opts) => opts,
        Err(msg) => return err_envelope("INVALID_CONFIG", &msg),
    };
    result_envelope(client.inner.exec_sandbox(name, cmd, opts))
}

/// Execute a shell script inside a sandbox through `sdk/rust`.
///
/// # Safety
/// `client`, `name`, and `script` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_shell_sandbox(
    client: *const MsbFfiClient,
    name: *const c_char,
    script: *const c_char,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope("INVALID_CONFIG", "name pointer was null or invalid UTF-8");
    };
    let Some(script) = (unsafe { read_c_str(script) }) else {
        return err_envelope("INVALID_CONFIG", "script pointer was null or invalid UTF-8");
    };
    result_envelope(client.inner.shell_sandbox(name, script))
}

/// Read a guest file and return `{ "dataBase64": "..." }`.
///
/// # Safety
/// `client`, `name`, and `path` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_fs_read(
    client: *const MsbFfiClient,
    name: *const c_char,
    path: *const c_char,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope("INVALID_CONFIG", "name pointer was null or invalid UTF-8");
    };
    let Some(path) = (unsafe { read_c_str(path) }) else {
        return err_envelope("INVALID_CONFIG", "path pointer was null or invalid UTF-8");
    };
    result_envelope(client.inner.fs_read(name, path))
}

/// Write base64-encoded bytes to a guest file.
///
/// # Safety
/// `client`, `name`, `path`, and `data_base64` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_fs_write(
    client: *const MsbFfiClient,
    name: *const c_char,
    path: *const c_char,
    data_base64: *const c_char,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope("INVALID_CONFIG", "name pointer was null or invalid UTF-8");
    };
    let Some(path) = (unsafe { read_c_str(path) }) else {
        return err_envelope("INVALID_CONFIG", "path pointer was null or invalid UTF-8");
    };
    let Some(data_b64) = (unsafe { read_c_str(data_base64) }) else {
        return err_envelope(
            "INVALID_CONFIG",
            "data_base64 pointer was null or invalid UTF-8",
        );
    };
    unit_envelope(client.inner.fs_write(name, path, data_b64))
}

/// List a guest directory and return JSON entries.
///
/// # Safety
/// `client`, `name`, and `path` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_fs_list(
    client: *const MsbFfiClient,
    name: *const c_char,
    path: *const c_char,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope("INVALID_CONFIG", "name pointer was null or invalid UTF-8");
    };
    let Some(path) = (unsafe { read_c_str(path) }) else {
        return err_envelope("INVALID_CONFIG", "path pointer was null or invalid UTF-8");
    };
    result_envelope(client.inner.fs_list(name, path))
}

/// Return the live sandbox status string.
///
/// # Safety
/// `client` and `name` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_sandbox_status(
    client: *const MsbFfiClient,
    name: *const c_char,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope("INVALID_CONFIG", "name pointer was null or invalid UTF-8");
    };
    result_envelope(client.inner.sandbox_status(name))
}

/// Execute a command over a native in-process SSH session (`inactivity_timeout_secs < 0` uses default; `0` disables).
///
/// # Safety
/// `client`, `name`, and `command` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_ssh_exec(
    client: *const MsbFfiClient,
    name: *const c_char,
    command: *const c_char,
    inactivity_timeout_secs: i64,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope("INVALID_CONFIG", "name pointer was null or invalid UTF-8");
    };
    let Some(command) = (unsafe { read_c_str(command) }) else {
        return err_envelope(
            "INVALID_CONFIG",
            "command pointer was null or invalid UTF-8",
        );
    };
    let timeout = if inactivity_timeout_secs < 0 {
        None
    } else {
        Some(inactivity_timeout_secs as u64)
    };
    result_envelope(client.inner.ssh_exec(name, command, timeout))
}

//--------------------------------------------------------------------------------------------------
// Functions: Snapshots & Cloud Services (C ABI)
//--------------------------------------------------------------------------------------------------

/// Capture a snapshot (local group or Cloud disk snapshot) for a sandbox.
///
/// # Safety
/// `client`, `name`, and `group` must be valid non-null pointers; `options_json` may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_sandbox_snapshot(
    client: *const MsbFfiClient,
    name: *const c_char,
    group: *const c_char,
    options_json: *const c_char,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope("INVALID_CONFIG", "name pointer was null or invalid UTF-8");
    };
    let Some(group) = (unsafe { read_c_str(group) }) else {
        return err_envelope("INVALID_CONFIG", "group pointer was null or invalid UTF-8");
    };
    let options = match unsafe { read_optional_c_str(options_json, "options_json") } {
        Ok(opts) => opts,
        Err(msg) => return err_envelope("INVALID_CONFIG", &msg),
    };
    result_envelope(client.inner.sandbox_snapshot(name, group, options))
}

/// List snapshots (local groups or Cloud disk snapshots).
///
/// # Safety
/// `client` must be a valid non-null pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_list_snapshots(client: *const MsbFfiClient) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    result_envelope(client.inner.list_snapshots())
}

/// Look up a snapshot by name or ID.
///
/// # Safety
/// `client` and `name` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_get_snapshot(
    client: *const MsbFfiClient,
    name: *const c_char,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope("INVALID_CONFIG", "name pointer was null or invalid UTF-8");
    };
    result_envelope(client.inner.get_snapshot(name))
}

/// Remove a snapshot by name, ID, or path.
///
/// # Safety
/// `client` and `name` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_remove_snapshot(
    client: *const MsbFfiClient,
    name: *const c_char,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope("INVALID_CONFIG", "name pointer was null or invalid UTF-8");
    };
    unit_envelope(client.inner.remove_snapshot(name))
}

/// Remove a snapshot strictly by its backend ID (ID-only on Cloud, never falling back to name lookup).
///
/// # Safety
/// `client` and `id` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_remove_snapshot_by_id(
    client: *const MsbFfiClient,
    id: *const c_char,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let Some(id) = (unsafe { read_c_str(id) }) else {
        return err_envelope("INVALID_CONFIG", "id pointer was null or invalid UTF-8");
    };
    unit_envelope(client.inner.remove_snapshot_by_id(id))
}

/// Restore a sandbox from a snapshot name, ID, or path.
///
/// # Safety
/// `client` and `snapshot` must be valid non-null pointers; `overrides_json` may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_restore_snapshot(
    client: *const MsbFfiClient,
    snapshot: *const c_char,
    overrides_json: *const c_char,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let Some(snapshot) = (unsafe { read_c_str(snapshot) }) else {
        return err_envelope(
            "INVALID_CONFIG",
            "snapshot pointer was null or invalid UTF-8",
        );
    };
    let overrides = match unsafe { read_optional_c_str(overrides_json, "overrides_json") } {
        Ok(opts) => opts,
        Err(msg) => return err_envelope("INVALID_CONFIG", &msg),
    };
    result_envelope(client.inner.restore_snapshot(snapshot, overrides))
}

/// Create a Cloud Service targeting `sandbox:port`.
///
/// # Safety
/// `client`, `slug`, and `sandbox` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_create_service(
    client: *const MsbFfiClient,
    slug: *const c_char,
    sandbox: *const c_char,
    port: u16,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let Some(slug) = (unsafe { read_c_str(slug) }) else {
        return err_envelope("INVALID_CONFIG", "slug pointer was null or invalid UTF-8");
    };
    let Some(sandbox) = (unsafe { read_c_str(sandbox) }) else {
        return err_envelope(
            "INVALID_CONFIG",
            "sandbox pointer was null or invalid UTF-8",
        );
    };
    result_envelope(client.inner.create_service(slug, sandbox, port))
}

/// Look up a Cloud Service by slug.
///
/// # Safety
/// `client` and `slug` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_get_service(
    client: *const MsbFfiClient,
    slug: *const c_char,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let Some(slug) = (unsafe { read_c_str(slug) }) else {
        return err_envelope("INVALID_CONFIG", "slug pointer was null or invalid UTF-8");
    };
    result_envelope(client.inner.get_service(slug))
}

/// List one page of Cloud Services (`options_json` may be null or `{ sandbox, limit, cursor }`).
///
/// # Safety
/// `client` must be a valid non-null pointer; `options_json` may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_list_services(
    client: *const MsbFfiClient,
    options_json: *const c_char,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let options = match unsafe { read_optional_c_str(options_json, "options_json") } {
        Ok(opts) => opts,
        Err(msg) => return err_envelope("INVALID_CONFIG", &msg),
    };
    result_envelope(client.inner.list_services(options))
}

/// Update a Cloud Service's target to `sandbox:port`.
///
/// # Safety
/// `client`, `slug`, and `sandbox` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_update_service(
    client: *const MsbFfiClient,
    slug: *const c_char,
    sandbox: *const c_char,
    port: u16,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let Some(slug) = (unsafe { read_c_str(slug) }) else {
        return err_envelope("INVALID_CONFIG", "slug pointer was null or invalid UTF-8");
    };
    let Some(sandbox) = (unsafe { read_c_str(sandbox) }) else {
        return err_envelope(
            "INVALID_CONFIG",
            "sandbox pointer was null or invalid UTF-8",
        );
    };
    result_envelope(client.inner.update_service(slug, sandbox, port))
}

/// Enable a disabled Cloud Service.
///
/// # Safety
/// `client` and `slug` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_enable_service(
    client: *const MsbFfiClient,
    slug: *const c_char,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let Some(slug) = (unsafe { read_c_str(slug) }) else {
        return err_envelope("INVALID_CONFIG", "slug pointer was null or invalid UTF-8");
    };
    result_envelope(client.inner.enable_service(slug))
}

/// Disable a Cloud Service while retaining its target.
///
/// # Safety
/// `client` and `slug` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_disable_service(
    client: *const MsbFfiClient,
    slug: *const c_char,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let Some(slug) = (unsafe { read_c_str(slug) }) else {
        return err_envelope("INVALID_CONFIG", "slug pointer was null or invalid UTF-8");
    };
    result_envelope(client.inner.disable_service(slug))
}

/// Remove a Cloud Service and release its slug.
///
/// # Safety
/// `client` and `slug` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_remove_service(
    client: *const MsbFfiClient,
    slug: *const c_char,
) -> *mut c_char {
    let Some(client) = (unsafe { client.as_ref() }) else {
        return err_envelope("INVALID_CONFIG", "client pointer was null");
    };
    let Some(slug) = (unsafe { read_c_str(slug) }) else {
        return err_envelope("INVALID_CONFIG", "slug pointer was null or invalid UTF-8");
    };
    unit_envelope(client.inner.remove_service(slug))
}

/// Free a string previously returned by an `msb_ffi_*` function.
///
/// # Safety
/// `ptr` must either be null or a pointer returned by one of the `msb_ffi_*` functions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        let _ = unsafe { CString::from_raw(ptr) };
    }
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

unsafe fn read_c_str(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .ok()
        .map(str::to_owned)
}

unsafe fn read_optional_c_str(ptr: *const c_char, field: &str) -> Result<Option<String>, String> {
    if ptr.is_null() {
        return Ok(None);
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map(|s| Some(s.to_owned()))
        .map_err(|_| format!("{field} pointer contained invalid UTF-8"))
}

fn into_c_string(value: String) -> *mut c_char {
    match CString::new(value) {
        Ok(c) => c.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

fn result_envelope(res: Result<String, NativeBridgeError>) -> *mut c_char {
    match res {
        Ok(canonical) => into_c_string(json!({ "ok": true, "result": canonical }).to_string()),
        Err(err) => native_err_envelope(&err),
    }
}

fn unit_envelope(res: Result<(), NativeBridgeError>) -> *mut c_char {
    match res {
        Ok(()) => into_c_string(json!({ "ok": true }).to_string()),
        Err(err) => native_err_envelope(&err),
    }
}

fn native_err_envelope(err: &NativeBridgeError) -> *mut c_char {
    if let NativeBridgeError::ServiceError {
        metadata_json,
        detail,
    } = err
    {
        let service_error = serde_json::from_str::<Value>(metadata_json).unwrap_or(Value::Null);
        return into_c_string(
            json!({
                "ok": false,
                "code": err.code(),
                "message": detail,
                "serviceError": service_error,
            })
            .to_string(),
        );
    }
    err_envelope(err.code(), &err.to_string())
}

fn err_envelope(code: &str, message: &str) -> *mut c_char {
    into_c_string(
        json!({
            "ok": false,
            "code": code,
            "message": message,
        })
        .to_string(),
    )
}
