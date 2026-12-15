//! Host secret-store administration bound to an explicit local context.
//!
//! Secret values cross the boundary length-aware (`value` + `value_len`) so a
//! NUL byte survives instead of truncating at a C-string terminator. References
//! are ordinary NUL-terminated C strings. Values are never included in an error
//! message, log line, or serialized request.

use std::os::raw::{c_char, c_uchar};

use microsandbox::{HostSecretStore, LocalContext, MicrosandboxError, Operation};

use super::{FfiError, Handle, bytes, context, cstr, run_c};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Resolve a context handle and reject a backend that cannot administer the host store.
fn local_context(handle: Handle) -> Result<LocalContext, FfiError> {
    let context = context::get(handle)?;
    context
        .as_local()
        .cloned()
        .ok_or_else(|| FfiError::from(MicrosandboxError::local_only(Operation::HostSecretStore)))
}

/// Return the bound context's host secret-store status as JSON.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_secret_store_status(
    cancel_id: u64,
    context_handle: Handle,
    buf: *mut c_uchar,
    len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, len, || {
        let local = local_context(context_handle)?;
        Ok(Box::pin(async move {
            let status = tokio::task::spawn_blocking(move || local.secret_store_status())
                .await
                .map_err(|error| {
                    FfiError::internal(format!("host secret store task failed: {error}"))
                })??;
            serde_json::to_string(&status).map_err(|error| FfiError::internal(error.to_string()))
        }))
    })
}

/// Validate a user-owned secret reference without accessing the backing store.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_secret_store_verify(
    cancel_id: u64,
    context_handle: Handle,
    reference: *const c_char,
    buf: *mut c_uchar,
    len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, len, || {
        let reference = unsafe { cstr(reference) }?;
        local_context(context_handle)?;
        HostSecretStore::verify_reference(&reference)?;
        Ok(Box::pin(async { Ok(r#"{"ok":true}"#.to_owned()) }))
    })
}

/// Store or replace a user-owned secret in the bound context's host store.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_secret_store_set(
    cancel_id: u64,
    context_handle: Handle,
    reference: *const c_char,
    value: *const c_uchar,
    value_len: usize,
    buf: *mut c_uchar,
    len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, len, || {
        let reference = unsafe { cstr(reference) }?;
        let value = unsafe { bytes(value, value_len) }?;
        let value = String::from_utf8(value)
            .map_err(|_| FfiError::invalid_argument("secret value must be valid UTF-8"))?;
        let local = local_context(context_handle)?;
        Ok(Box::pin(async move {
            tokio::task::spawn_blocking(move || local.set_secret(&reference, &value))
                .await
                .map_err(|error| {
                    FfiError::internal(format!("host secret store task failed: {error}"))
                })??;
            Ok(r#"{"ok":true}"#.to_owned())
        }))
    })
}

/// Remove a user-owned secret from the bound context's host store.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_secret_store_remove(
    cancel_id: u64,
    context_handle: Handle,
    reference: *const c_char,
    buf: *mut c_uchar,
    len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, len, || {
        let reference = unsafe { cstr(reference) }?;
        let local = local_context(context_handle)?;
        Ok(Box::pin(async move {
            tokio::task::spawn_blocking(move || local.remove_secret(&reference))
                .await
                .map_err(|error| {
                    FfiError::internal(format!("host secret store task failed: {error}"))
                })??;
            Ok(r#"{"ok":true}"#.to_owned())
        }))
    })
}
