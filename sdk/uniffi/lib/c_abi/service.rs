//! C-ABI Cloud Service CRUD and enable/disable symbols.

use std::ffi::c_char;

use crate::error::CODE_INVALID_CONFIG;

use super::envelope::{
    err_envelope, read_c_str, read_optional_c_str, result_envelope, unit_envelope,
};
use super::transport::MsbFfiClient;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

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
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    let Some(slug) = (unsafe { read_c_str(slug) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "slug pointer was null or invalid UTF-8",
        );
    };
    let Some(sandbox) = (unsafe { read_c_str(sandbox) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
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
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    let Some(slug) = (unsafe { read_c_str(slug) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "slug pointer was null or invalid UTF-8",
        );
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
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    let options = match unsafe { read_optional_c_str(options_json, "options_json") } {
        Ok(opts) => opts,
        Err(msg) => return err_envelope(CODE_INVALID_CONFIG, &msg),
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
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    let Some(slug) = (unsafe { read_c_str(slug) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "slug pointer was null or invalid UTF-8",
        );
    };
    let Some(sandbox) = (unsafe { read_c_str(sandbox) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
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
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    let Some(slug) = (unsafe { read_c_str(slug) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "slug pointer was null or invalid UTF-8",
        );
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
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    let Some(slug) = (unsafe { read_c_str(slug) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "slug pointer was null or invalid UTF-8",
        );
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
        return err_envelope(CODE_INVALID_CONFIG, "client pointer was null");
    };
    let Some(slug) = (unsafe { read_c_str(slug) }) else {
        return err_envelope(
            CODE_INVALID_CONFIG,
            "slug pointer was null or invalid UTF-8",
        );
    };
    unit_envelope(client.inner.remove_service(slug))
}
