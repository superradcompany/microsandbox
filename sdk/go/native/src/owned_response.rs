//! Exact-size owned responses for the Go SDK FFI.
//!
//! Owned entry points allocate their JSON at its actual size instead of
//! writing into a caller-provided fixed buffer. The Go caller copies the bytes
//! and releases the allocation through `msb_agent_free_bytes`.

use std::os::raw::{c_char, c_uchar};

use crate::{
    FfiError, cancel_unregister, err_ptr, lookup_cancel_token, rt, run_cancellable,
    write_agent_bytes,
};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Like `run_c`, but transfers an exact-size Rust-owned allocation instead of
/// writing into a caller-provided fixed buffer.
///
/// Null output slots are rejected before dispatch. Both slots are cleared
/// before fallible work so a failed call never exposes stale memory. On
/// success the JSON bytes are written through `write_agent_bytes`; the caller
/// owns them and must release them with `msb_agent_free_bytes`.
pub(crate) fn run_c_owned(
    cancel_id: u64,
    out_ptr: *mut *mut c_uchar,
    out_len: *mut usize,
    f: impl FnOnce() -> Result<
        std::pin::Pin<Box<dyn std::future::Future<Output = Result<String, FfiError>> + Send>>,
        FfiError,
    >,
) -> *mut c_char {
    let result = (|| -> Result<(), FfiError> {
        if out_ptr.is_null() || out_len.is_null() {
            return Err(FfiError::invalid_argument("null output pointer argument"));
        }
        // Initialize both slots before any fallible work so errors never expose stale memory.
        unsafe {
            *out_ptr = std::ptr::null_mut();
            *out_len = 0;
        }
        let token = lookup_cancel_token(cancel_id)?;
        let fut = f()?;
        // Windows CGO threads can have only a 1 MiB native stack. Drive the future through the
        // existing Rust worker pool, matching `run_c`, while this FFI call still waits before
        // writing its caller-owned output slots.
        #[cfg(windows)]
        let json = rt()
            .block_on(rt().spawn(run_cancellable(token, fut)))
            .map_err(|error| {
                FfiError::internal(format!("native operation task failed: {error}"))
            })??;
        #[cfg(not(windows))]
        let json = rt().block_on(run_cancellable(token, fut))?;
        write_agent_bytes(json.into_bytes(), out_ptr, out_len)
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    type OwnedOperation =
        std::pin::Pin<Box<dyn std::future::Future<Output = Result<String, FfiError>> + Send>>;

    fn error_kind(ptr: *mut c_char) -> String {
        let message = unsafe { std::ffi::CStr::from_ptr(ptr) }
            .to_str()
            .expect("error is valid UTF-8")
            .to_owned();
        unsafe { crate::msb_free_string(ptr) };
        let error: serde_json::Value = serde_json::from_str(&message).expect("error is valid JSON");
        error["kind"]
            .as_str()
            .expect("error kind is a string")
            .to_owned()
    }

    fn pending_operation() -> OwnedOperation {
        panic!("invalid output must not dispatch an operation");
    }

    #[test]
    fn owned_run_refuses_invalid_slots_before_dispatch() {
        let cancel = unsafe { crate::msb_cancel_alloc() };
        let mut length = 0;
        let failure = run_c_owned(cancel, std::ptr::null_mut(), &mut length, || {
            Ok(pending_operation())
        });
        assert_eq!(error_kind(failure), crate::error_kind::INVALID_ARGUMENT);
        assert_eq!(length, 0);
        assert!(crate::lookup_cancel_token(cancel).is_err());

        let cancel = unsafe { crate::msb_cancel_alloc() };
        let mut out = std::ptr::null_mut();
        let failure = run_c_owned(cancel, &mut out, std::ptr::null_mut(), || {
            Ok(pending_operation())
        });
        assert_eq!(error_kind(failure), crate::error_kind::INVALID_ARGUMENT);
        assert!(out.is_null());
        assert!(crate::lookup_cancel_token(cancel).is_err());
    }

    #[test]
    fn owned_run_error_returns_no_allocation_and_unregisters() {
        let cancel = unsafe { crate::msb_cancel_alloc() };
        let mut out = std::ptr::null_mut();
        let mut length = 99;
        let failure = run_c_owned(cancel, &mut out, &mut length, || {
            let operation: OwnedOperation =
                Box::pin(async { Err(FfiError::internal("synthetic failure")) });
            Ok(operation)
        });

        assert_eq!(error_kind(failure), crate::error_kind::INTERNAL);
        assert!(out.is_null());
        assert_eq!(length, 0);
        assert!(crate::lookup_cancel_token(cancel).is_err());
    }

    #[test]
    fn owned_run_accepts_empty_payload() {
        let cancel = unsafe { crate::msb_cancel_alloc() };
        let mut out = std::ptr::null_mut();
        let mut length = 99;
        let failure = run_c_owned(cancel, &mut out, &mut length, || {
            let operation: OwnedOperation = Box::pin(async { Ok(String::new()) });
            Ok(operation)
        });

        assert!(failure.is_null());
        assert!(out.is_null());
        assert_eq!(length, 0);
        assert!(crate::lookup_cancel_token(cancel).is_err());
    }

    #[test]
    fn owned_run_transfers_payload_larger_than_legacy_buffer() {
        let expected = "x".repeat((1 << 20) + 64);
        let mut out = std::ptr::null_mut();
        let mut length = 0;
        let cancel = unsafe { crate::msb_cancel_alloc() };

        let failure = run_c_owned(cancel, &mut out, &mut length, || {
            let payload = expected.clone();
            let operation: OwnedOperation = Box::pin(async move { Ok(payload) });
            Ok(operation)
        });

        assert!(failure.is_null());
        assert_eq!(
            unsafe { std::slice::from_raw_parts(out, length) },
            expected.as_bytes()
        );
        unsafe { crate::msb_agent_free_bytes(out, length) };
        assert!(crate::lookup_cancel_token(cancel).is_err());
    }
}
