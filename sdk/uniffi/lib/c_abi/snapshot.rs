//! C-ABI snapshot capture, listing, lookup, removal, and restore symbols.

use std::ffi::c_char;

use crate::error::CODE_INVALID_CONFIG;

use super::envelope::{
    err_envelope, read_c_str, read_optional_c_str, result_envelope, unit_envelope,
};
use super::transport::MsbFfiClient;

//--------------------------------------------------------------------------------------------------
// Functions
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
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "name pointer was null or invalid UTF-8",
        );
    };
    let Some(group) = (unsafe { read_c_str(group) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "group pointer was null or invalid UTF-8",
        );
    };
    let options = match unsafe { read_optional_c_str(options_json, "options_json") } {
        Ok(opts) => opts,
        Err(msg) => return err_envelope(CODE_INVALID_CONFIG, &msg),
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
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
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
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "name pointer was null or invalid UTF-8",
        );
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
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    let Some(name) = (unsafe { read_c_str(name) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "name pointer was null or invalid UTF-8",
        );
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
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    let Some(id) = (unsafe { read_c_str(id) }) else {
        return err_envelope(CODE_INVALID_CONFIG, "id pointer was null or invalid UTF-8");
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
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    let Some(snapshot) = (unsafe { read_c_str(snapshot) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "snapshot pointer was null or invalid UTF-8",
        );
    };
    let overrides = match unsafe { read_optional_c_str(overrides_json, "overrides_json") } {
        Ok(opts) => opts,
        Err(msg) => return err_envelope(CODE_INVALID_CONFIG, &msg),
    };
    result_envelope(client.inner.restore_snapshot(snapshot, overrides))
}
