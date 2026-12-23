//! C-ABI callback transport, opaque client handle lifecycle, and stateless validation symbols.

use std::ffi::{CStr, CString, c_char, c_void};
use std::ptr;
use std::sync::Arc;

use serde_json::{Value, json};

use crate::client::NativeBridgeClient;
use crate::error::{CODE_INVALID_CONFIG, CODE_TRANSPORT_ERROR, NativeBridgeError};
use crate::transport::NativeBridgeTransport;
use crate::validation::{
    build_sandbox_config_json, build_volume_config_json, ensure_runtime, has_cloud_runtime,
    has_local_runtime, is_runtime_installed, sdk_version, validate_network_policy_json,
    validate_sandbox_name,
};

use super::envelope::{
    err_envelope, into_c_string, read_c_str, read_optional_c_str, result_envelope,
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
    pub(super) inner: Arc<NativeBridgeClient>,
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

        // SAFETY: The callback guarantees a terminated reply until free_reply, after this copy.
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
                .unwrap_or(CODE_TRANSPORT_ERROR);
            let detail = parsed
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("host RPC callback failed")
                .to_owned();
            return Err(NativeBridgeError::from_wire_code(code, detail));
        }

        Ok(reply)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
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
    // SAFETY: Forward the caller’s valid optional C string and request no output slot.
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
        // SAFETY: The checked output slot is writable and receives null or a caller-owned string.
        unsafe { *out_error = ptr::null_mut() };
    }
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let opts = match unsafe { read_optional_c_str(options_json, "options_json") } {
        Ok(opts) => opts,
        Err(msg) => {
            if !out_error.is_null() {
                // SAFETY: The checked output slot is writable and receives null or a caller-owned string.
                unsafe { *out_error = err_envelope(CODE_INVALID_CONFIG, &msg) };
            }
            return ptr::null_mut();
        }
    };
    match NativeBridgeClient::new_local(opts) {
        Ok(inner) => Box::into_raw(Box::new(MsbFfiClient { inner })),
        Err(err) => {
            if !out_error.is_null() {
                // SAFETY: The checked output slot is writable and receives null or a caller-owned string.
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
    // SAFETY: Forward the caller’s valid optional C string and request no output slot.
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
        // SAFETY: The checked output slot is writable and receives null or a caller-owned string.
        unsafe { *out_error = ptr::null_mut() };
    }
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let opts = match unsafe { read_optional_c_str(options_json, "options_json") } {
        Ok(opts) => opts,
        Err(msg) => {
            if !out_error.is_null() {
                // SAFETY: The checked output slot is writable and receives null or a caller-owned string.
                unsafe { *out_error = err_envelope(CODE_INVALID_CONFIG, &msg) };
            }
            return ptr::null_mut();
        }
    };
    match NativeBridgeClient::new_cloud(opts) {
        Ok(inner) => Box::into_raw(Box::new(MsbFfiClient { inner })),
        Err(err) => {
            if !out_error.is_null() {
                // SAFETY: The checked output slot is writable and receives null or a caller-owned string.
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
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let Some(name_str) = (unsafe { read_c_str(name) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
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
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let Some(raw) = (unsafe { read_c_str(policy_json) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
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
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let Some(raw) = (unsafe { read_c_str(spec_json) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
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
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let Some(raw) = (unsafe { read_c_str(spec_json) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "spec_json pointer was null or invalid UTF-8",
        );
    };
    result_envelope(build_volume_config_json(raw))
}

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
        // SAFETY: The caller returns unique ownership of a live Box from client_new exactly once.
        let _ = unsafe { Box::from_raw(client) };
    }
}

/// Free a string previously returned by an `msb_ffi_*` function.
///
/// # Safety
/// `ptr` must either be null or a pointer returned by one of the `msb_ffi_*` functions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        // SAFETY: The caller returns the unmodified CString allocation exactly once.
        let _ = unsafe { CString::from_raw(ptr) };
    }
}
