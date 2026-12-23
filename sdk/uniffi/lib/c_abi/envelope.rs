//! C string decoding and JSON envelope formatting helpers for the C-ABI surface.

use std::ffi::{CStr, CString, c_char};
use std::ptr;

use serde_json::{Value, json};

use crate::error::NativeBridgeError;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Read a required NUL-terminated UTF-8 C string, returning `None` for null or invalid UTF-8.
pub(super) unsafe fn read_c_str(ptr: *const c_char) -> Option<String> {
    // SAFETY: The caller supplies a null pointer or a C string valid through this copy.
    unsafe { read_optional_c_str(ptr, "input") }.ok().flatten()
}

/// Read an optional NUL-terminated UTF-8 C string, returning `Err` only for non-null invalid UTF-8.
pub(super) unsafe fn read_optional_c_str(
    ptr: *const c_char,
    field: &str,
) -> Result<Option<String>, String> {
    if ptr.is_null() {
        return Ok(None);
    }
    // SAFETY: The caller keeps non-null input NUL-terminated and readable until copied.
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map(|s| Some(s.to_owned()))
        .map_err(|_| format!("{field} pointer contained invalid UTF-8"))
}

/// Allocate a NUL-terminated C string from a Rust `String` (freed via `msb_ffi_free_string`).
pub(super) fn into_c_string(value: String) -> *mut c_char {
    match CString::new(value) {
        Ok(c) => c.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

/// Encode a `Result<String, NativeBridgeError>` into a C-allocated JSON envelope.
pub(super) fn result_envelope(res: Result<String, NativeBridgeError>) -> *mut c_char {
    match res {
        Ok(canonical) => into_c_string(json!({ "ok": true, "result": canonical }).to_string()),
        Err(err) => native_err_envelope(&err),
    }
}

/// Encode a `Result<(), NativeBridgeError>` into a C-allocated JSON envelope.
pub(super) fn unit_envelope(res: Result<(), NativeBridgeError>) -> *mut c_char {
    match res {
        Ok(()) => into_c_string(json!({ "ok": true }).to_string()),
        Err(err) => native_err_envelope(&err),
    }
}

/// Encode a [`NativeBridgeError`] into a JSON error envelope, preserving structured Service metadata.
pub(super) fn native_err_envelope(err: &NativeBridgeError) -> *mut c_char {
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

/// Encode a plain `{ "ok": false, "code", "message" }` JSON envelope as a C string.
pub(super) fn err_envelope(code: &str, message: &str) -> *mut c_char {
    into_c_string(
        json!({
            "ok": false,
            "code": code,
            "message": message,
        })
        .to_string(),
    )
}
