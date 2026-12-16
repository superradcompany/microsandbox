//! Host secret-store administration bound to an explicit local context.
//!
//! Secret values cross the boundary length-aware (`value` + `value_len`) so a
//! NUL byte survives instead of truncating at a C-string terminator. References
//! are ordinary NUL-terminated C strings. Values are never included in an error
//! message, log line, or serialized request.

use std::os::raw::{c_char, c_uchar};

use microsandbox::{
    HostSecretStore, LocalContext, MicrosandboxError, MicrosandboxResult, Operation,
};

use super::{
    FfiError, Handle, bytes, cancel_unregister, check_output_capacity, context, cstr, error_kind,
    lookup_cancel_token, rt, run, run_c,
};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const OK_RESPONSE: &str = r#"{"ok":true}"#;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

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
            let status = local.host_secret_store_status()?;
            serde_json::to_string(status).map_err(|error| FfiError::internal(error.to_string()))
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
        Ok(Box::pin(async { Ok(OK_RESPONSE.to_owned()) }))
    })
}

/// Store or replace a user-owned secret in the bound context's host store.
/// Cancellation is honored before the mutation starts. Once started, the call returns its outcome.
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
    run_mutation(cancel_id, buf, len, || {
        let reference = unsafe { cstr(reference) }?;
        let value = unsafe { bytes(value, value_len) }?;
        let value = String::from_utf8(value)
            .map_err(|_| FfiError::invalid_argument("secret value must be valid UTF-8"))?;
        let local = local_context(context_handle)?;
        Ok(move || local.set_secret(&reference, &value))
    })
}

/// Remove a user-owned secret from the bound context's host store.
/// Cancellation is honored before the mutation starts. Once started, the call returns its outcome.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_secret_store_remove(
    cancel_id: u64,
    context_handle: Handle,
    reference: *const c_char,
    buf: *mut c_uchar,
    len: usize,
) -> *mut c_char {
    run_mutation(cancel_id, buf, len, || {
        let reference = unsafe { cstr(reference) }?;
        let local = local_context(context_handle)?;
        Ok(move || local.remove_secret(&reference))
    })
}

/// Resolve a context handle and reject a backend that cannot administer the host store.
fn local_context(handle: Handle) -> Result<LocalContext, FfiError> {
    let context = context::get(handle)?;
    context
        .as_local()
        .cloned()
        .ok_or_else(|| FfiError::from(MicrosandboxError::local_only(Operation::HostSecretStore)))
}

/// Wait for an admitted mutation so cancellation cannot detach a pending write.
fn run_mutation<F>(
    cancel_id: u64,
    buf: *mut c_uchar,
    len: usize,
    prepare: impl FnOnce() -> Result<F, FfiError>,
) -> *mut c_char
where
    F: FnOnce() -> MicrosandboxResult<()> + Send + 'static,
{
    let result = run(buf, len, || {
        let token = lookup_cancel_token(cancel_id)?;
        if token.is_cancelled() {
            return Err(FfiError::new(error_kind::CANCELLED, "cancelled"));
        }

        check_output_capacity(len, OK_RESPONSE)?;
        if buf.is_null() {
            return Err(FfiError::invalid_argument("null output buffer"));
        }

        let mutate = prepare()?;
        let task = rt().spawn_blocking(move || {
            if token.is_cancelled() {
                return Err(FfiError::new(error_kind::CANCELLED, "cancelled"));
            }

            mutate().map_err(FfiError::from)
        });
        rt().block_on(task).map_err(|error| {
            FfiError::internal(format!("host secret store task failed: {error}"))
        })??;
        Ok(OK_RESPONSE.to_owned())
    });
    cancel_unregister(cancel_id);
    result
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::ffi::CStr;

    use super::{OK_RESPONSE, run_mutation};
    use crate::{cancel_trigger, msb_cancel_alloc, msb_free_string};

    #[test]
    fn cancelled_mutation_does_not_start() {
        let mut output = [0; 32];
        let cancel_id = unsafe { msb_cancel_alloc() };

        let error = run_mutation(cancel_id, output.as_mut_ptr(), output.len(), || {
            cancel_trigger(cancel_id);
            Ok(|| panic!("cancelled mutation started"))
        });

        assert!(!error.is_null());
        let response = unsafe { CStr::from_ptr(error) }
            .to_string_lossy()
            .into_owned();
        unsafe { msb_free_string(error) };
        assert!(response.contains(r#""kind":"cancelled""#), "{response}");
    }

    #[test]
    fn cancellation_during_mutation_returns_its_result() {
        let mut output = [0; 32];
        let cancel_id = unsafe { msb_cancel_alloc() };

        let error = run_mutation(cancel_id, output.as_mut_ptr(), output.len(), || {
            Ok(move || {
                cancel_trigger(cancel_id);
                Ok(())
            })
        });

        assert!(error.is_null());
        let response = CStr::from_bytes_until_nul(&output).unwrap();
        assert_eq!(response.to_str().unwrap(), OK_RESPONSE);
    }
}
