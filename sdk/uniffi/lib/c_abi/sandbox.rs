//! C-ABI sandbox lifecycle, execution, filesystem, and volume symbols.

use std::ffi::c_char;

use crate::error::CODE_INVALID_CONFIG;

use super::envelope::{
    err_envelope, read_c_str, read_optional_c_str, result_envelope, unit_envelope,
};
use super::transport::MsbFfiClient;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Borrow a live opaque client for the duration of an FFI call.
unsafe fn borrow_client<'a>(client: *const MsbFfiClient) -> Option<&'a MsbFfiClient> {
    // SAFETY: The caller guarantees the client remains allocated and shared for 'a.
    unsafe { client.as_ref() }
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
    // SAFETY: The caller keeps this nullable client live until the call returns.
    let Some(client) = (unsafe { borrow_client(client) }) else {
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let Some(spec) = (unsafe { read_c_str(spec_json) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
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
    // SAFETY: The caller keeps this nullable client live until the call returns.
    let Some(client) = (unsafe { borrow_client(client) }) else {
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "name pointer was null or invalid UTF-8",
        );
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
    // SAFETY: The caller keeps this nullable client live until the call returns.
    let Some(client) = (unsafe { borrow_client(client) }) else {
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let Some(handle_id) = (unsafe { read_c_str(handle_id) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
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
    // SAFETY: The caller keeps this nullable client live until the call returns.
    let Some(client) = (unsafe { borrow_client(client) }) else {
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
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
    // SAFETY: The caller keeps this nullable client live until the call returns.
    let Some(client) = (unsafe { borrow_client(client) }) else {
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "name pointer was null or invalid UTF-8",
        );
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
    // SAFETY: The caller keeps this nullable client live until the call returns.
    let Some(client) = (unsafe { borrow_client(client) }) else {
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "name pointer was null or invalid UTF-8",
        );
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
    // SAFETY: The caller keeps this nullable client live until the call returns.
    let Some(client) = (unsafe { borrow_client(client) }) else {
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "name pointer was null or invalid UTF-8",
        );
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
    // SAFETY: The caller keeps this nullable client live until the call returns.
    let Some(client) = (unsafe { borrow_client(client) }) else {
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "name pointer was null or invalid UTF-8",
        );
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
    // SAFETY: The caller keeps this nullable client live until the call returns.
    let Some(client) = (unsafe { borrow_client(client) }) else {
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "name pointer was null or invalid UTF-8",
        );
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
    // SAFETY: The caller keeps this nullable client live until the call returns.
    let Some(client) = (unsafe { borrow_client(client) }) else {
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "name pointer was null or invalid UTF-8",
        );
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
    // SAFETY: The caller keeps this nullable client live until the call returns.
    let Some(client) = (unsafe { borrow_client(client) }) else {
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let Some(spec) = (unsafe { read_c_str(spec_json) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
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
    // SAFETY: The caller keeps this nullable client live until the call returns.
    let Some(client) = (unsafe { borrow_client(client) }) else {
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "name pointer was null or invalid UTF-8",
        );
    };
    result_envelope(client.inner.get_volume(name))
}

/// List named volumes through `sdk/rust` `BridgeContext`.
///
/// # Safety
/// `client` must be a valid non-null pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_ffi_client_list_volumes(client: *const MsbFfiClient) -> *mut c_char {
    // SAFETY: The caller keeps this nullable client live until the call returns.
    let Some(client) = (unsafe { borrow_client(client) }) else {
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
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
    // SAFETY: The caller keeps this nullable client live until the call returns.
    let Some(client) = (unsafe { borrow_client(client) }) else {
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "name pointer was null or invalid UTF-8",
        );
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
    // SAFETY: The caller keeps this nullable client live until the call returns.
    let Some(client) = (unsafe { borrow_client(client) }) else {
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "name pointer was null or invalid UTF-8",
        );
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
    // SAFETY: The caller keeps this nullable client live until the call returns.
    let Some(client) = (unsafe { borrow_client(client) }) else {
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "name pointer was null or invalid UTF-8",
        );
    };
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let Some(cmd) = (unsafe { read_c_str(cmd) }) else {
        return err_envelope(CODE_INVALID_CONFIG, "cmd pointer was null or invalid UTF-8");
    };
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let opts = match unsafe { read_optional_c_str(options_json, "options_json") } {
        Ok(opts) => opts,
        Err(msg) => return err_envelope(CODE_INVALID_CONFIG, &msg),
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
    // SAFETY: The caller keeps this nullable client live until the call returns.
    let Some(client) = (unsafe { borrow_client(client) }) else {
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "name pointer was null or invalid UTF-8",
        );
    };
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let Some(script) = (unsafe { read_c_str(script) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "script pointer was null or invalid UTF-8",
        );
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
    // SAFETY: The caller keeps this nullable client live until the call returns.
    let Some(client) = (unsafe { borrow_client(client) }) else {
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "name pointer was null or invalid UTF-8",
        );
    };
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let Some(path) = (unsafe { read_c_str(path) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "path pointer was null or invalid UTF-8",
        );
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
    // SAFETY: The caller keeps this nullable client live until the call returns.
    let Some(client) = (unsafe { borrow_client(client) }) else {
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "name pointer was null or invalid UTF-8",
        );
    };
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let Some(path) = (unsafe { read_c_str(path) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "path pointer was null or invalid UTF-8",
        );
    };
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let Some(data_b64) = (unsafe { read_c_str(data_base64) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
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
    // SAFETY: The caller keeps this nullable client live until the call returns.
    let Some(client) = (unsafe { borrow_client(client) }) else {
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "name pointer was null or invalid UTF-8",
        );
    };
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let Some(path) = (unsafe { read_c_str(path) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "path pointer was null or invalid UTF-8",
        );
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
    // SAFETY: The caller keeps this nullable client live until the call returns.
    let Some(client) = (unsafe { borrow_client(client) }) else {
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "name pointer was null or invalid UTF-8",
        );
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
    // SAFETY: The caller keeps this nullable client live until the call returns.
    let Some(client) = (unsafe { borrow_client(client) }) else {
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "name pointer was null or invalid UTF-8",
        );
    };
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    let Some(command) = (unsafe { read_c_str(command) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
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
