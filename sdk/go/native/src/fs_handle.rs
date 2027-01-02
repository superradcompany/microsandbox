//! Registry and entry points for owned guest filesystem handles.
//!
//! Opening a guest file or directory produces a Rust `FsHandle` owned by a
//! dedicated registry behind a `u64` id, in a namespace separate from
//! sandbox, exec, and stream handles. The Rust handle is not cloneable, so
//! each slot wraps it in `Mutex<Option<..>>`: operations borrow it through
//! `with_fs_handle` while close takes it out and removes the slot.

use std::{
    collections::HashMap,
    future::Future,
    os::raw::{c_char, c_uchar},
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, RwLock,
        atomic::{AtomicU64, Ordering},
    },
};

use base64::Engine;
use microsandbox::sandbox::fs::{FsHandle, FsOpenOptions, FsSetAttrs};

use crate::{
    FfiError, Handle, cancel_unregister, cstr, err_ptr,
    fs_metadata::{fs_list_metadata_json, fs_metadata_json},
    get, lookup_cancel_token, register_fs_read, register_fs_write, rt, run, run_c, run_cancellable,
    write_agent_bytes, write_output,
};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Next id in the fs-handle namespace. Ids start at 1 because the Go side
/// treats a zero handle as "unset".
static NEXT_FS_HANDLE: AtomicU64 = AtomicU64::new(1);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// One registry slot. The `Option` empties when a close takes the handle out;
/// `FsHandle` is not cloneable, so the slot owns the only copy.
type FsHandleEntry = Arc<Mutex<Option<FsHandle>>>;

/// File-open options decoded from `msb_fs_open_file`'s `opts_json` payload.
///
/// Mirrors the protocol `FsOpenOptions` with snake_case keys. Unknown keys are
/// rejected so a newer Go SDK fails loudly instead of silently dropping a
/// requested option here.
#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct GoFsOpenOptions {
    /// Open for reading.
    #[serde(default)]
    read: bool,

    /// Open for writing.
    #[serde(default)]
    write: bool,

    /// Position writes at the end of the file.
    #[serde(default)]
    append: bool,

    /// Create the file when it is missing.
    #[serde(default)]
    create: bool,

    /// Truncate the file after opening.
    #[serde(default)]
    truncate: bool,

    /// Create a new file; fail when it already exists.
    #[serde(default)]
    create_new: bool,

    /// Permission bits to apply when the file is created.
    mode: Option<u32>,

    /// Guest `user[:group]` to open as; `None` uses root.
    user: Option<String>,
}

/// Metadata attributes decoded from a set-stat `attrs_json` payload.
///
/// Mirrors the protocol `FsSetAttrs` with snake_case keys. Every field is
/// optional: an absent value leaves that attribute unchanged. Unknown keys are
/// rejected so a newer Go SDK fails loudly instead of silently dropping a
/// requested attribute here.
#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct GoFsSetAttrs {
    /// Unix permission bits.
    mode: Option<u32>,

    /// Owner user ID.
    uid: Option<u32>,

    /// Owner group ID.
    gid: Option<u32>,

    /// File size in bytes.
    size: Option<u64>,

    /// Access time as Unix timestamp seconds.
    atime: Option<i64>,

    /// Modification time as Unix timestamp seconds.
    mtime: Option<i64>,
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl From<GoFsOpenOptions> for FsOpenOptions {
    fn from(opts: GoFsOpenOptions) -> Self {
        Self {
            read: opts.read,
            write: opts.write,
            append: opts.append,
            create: opts.create,
            truncate: opts.truncate,
            create_new: opts.create_new,
            mode: opts.mode,
            user: opts.user,
        }
    }
}

impl From<GoFsSetAttrs> for FsSetAttrs {
    fn from(attrs: GoFsSetAttrs) -> Self {
        Self {
            mode: attrs.mode,
            uid: attrs.uid,
            gid: attrs.gid,
            size: attrs.size,
            atime: attrs.atime,
            mtime: attrs.mtime,
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// The registry mapping fs-handle ids to their slots.
fn fs_handle_registry() -> &'static RwLock<HashMap<Handle, FsHandleEntry>> {
    static REG: OnceLock<RwLock<HashMap<Handle, FsHandleEntry>>> = OnceLock::new();
    REG.get_or_init(|| RwLock::new(HashMap::new()))
}

/// Store an opened handle and return its new registry id.
fn register_fs_handle(handle: FsHandle) -> Result<Handle, FfiError> {
    let h = NEXT_FS_HANDLE.fetch_add(1, Ordering::Relaxed);
    fs_handle_registry()
        .write()
        .map_err(|_| FfiError::internal("fs_handle registry lock poisoned"))?
        .insert(h, Arc::new(Mutex::new(Some(handle))));
    Ok(h)
}

/// Clone the registry entry for `handle`, or report an invalid handle.
///
/// The slot itself may already be empty (closed concurrently); callers that
/// need a live handle must check it through [`with_fs_handle`].
fn get_fs_handle(handle: Handle) -> Result<FsHandleEntry, FfiError> {
    fs_handle_registry()
        .read()
        .map_err(|_| FfiError::internal("fs_handle registry lock poisoned"))?
        .get(&handle)
        .cloned()
        .ok_or_else(|| FfiError::invalid_fs_handle(handle))
}

/// Remove a handle's registry entry and take the handle out of its slot.
///
/// The entry is removed before the slot is locked: a concurrent operation
/// holding the slot must not leave the id registered (and the run it retains
/// alive) just because the close lost the lock race. A busy slot therefore
/// still reports the internal busy error while the id is already gone.
///
/// Returns `Ok(None)` for an already-emptied slot (a concurrent close won the
/// race) and an invalid-handle error for an unregistered id.
fn take_fs_handle(handle: Handle) -> Result<Option<FsHandle>, FfiError> {
    let entry = get_fs_handle(handle)?;
    fs_handle_registry()
        .write()
        .map_err(|_| FfiError::internal("fs_handle registry lock poisoned"))?
        .remove(&handle);
    let mut slot = lock_fs_slot(&entry)?;
    Ok(slot.take())
}

/// Lock a registry slot without waiting.
///
/// A lock held by another FFI call maps to an internal "busy" error so one
/// handle can never block an unrelated thread indefinitely.
fn lock_fs_slot(entry: &FsHandleEntry) -> Result<MutexGuard<'_, Option<FsHandle>>, FfiError> {
    entry
        .try_lock()
        .map_err(|_| FfiError::internal("fs handle busy"))
}

/// Run one cancellable operation against a borrowed registry handle.
///
/// `run_c` needs owned, `Send` futures, which a borrowed handle cannot
/// provide: its future borrows the slot's guard. This helper is the borrowed
/// path instead: look up the cancel token, fetch and lock the slot (busy ->
/// internal error), reject an emptied slot as an invalid handle, then block on
/// the caller's future. The caller owns `cancel_unregister` for the allocated
/// cancel id, matching the other manual blocking-call entry points.
fn with_fs_handle<T>(
    cancel_id: u64,
    id: Handle,
    f: impl FnOnce(&FsHandle) -> Pin<Box<dyn Future<Output = Result<T, FfiError>> + '_>>,
) -> Result<T, FfiError> {
    let token = lookup_cancel_token(cancel_id)?;
    let entry = get_fs_handle(id)?;
    let slot = lock_fs_slot(&entry)?;
    let handle = slot
        .as_ref()
        .ok_or_else(|| FfiError::invalid_fs_handle(id))?;
    let result = rt().block_on(run_cancellable(token, f(handle)));
    // Enter the runtime before dropping `entry` so if a concurrent `Close`
    // removed this id from the registry while the slot was busy, `FsHandleState::drop`
    // can spawn the guest close instead of skipping it without an active runtime.
    let _enter = rt().enter();
    drop(slot);
    drop(entry);
    result
}

/// Decode `msb_fs_open_file`'s options payload.
///
/// A null pointer means the all-unset default; malformed JSON and unknown keys
/// are invalid-argument errors rather than silently dropped options.
fn decode_open_options(opts_json: *const c_char) -> Result<GoFsOpenOptions, FfiError> {
    if opts_json.is_null() {
        return Ok(GoFsOpenOptions::default());
    }
    let raw = unsafe { cstr(opts_json) }?;
    serde_json::from_str(&raw)
        .map_err(|e| FfiError::invalid_argument(format!("invalid fs open options JSON: {e}")))
}

/// Decode a set-stat `attrs_json` payload.
///
/// A null pointer requests no attribute changes; malformed JSON and unknown
/// keys are invalid-argument errors rather than silently dropped attributes.
fn decode_set_attrs(attrs_json: *const c_char) -> Result<GoFsSetAttrs, FfiError> {
    if attrs_json.is_null() {
        return Ok(GoFsSetAttrs::default());
    }
    let raw = unsafe { cstr(attrs_json) }?;
    serde_json::from_str(&raw)
        .map_err(|e| FfiError::invalid_argument(format!("invalid fs set attrs JSON: {e}")))
}

/// Map the FFI length pair onto the core's optional length bound.
///
/// A missing length is unbounded (read to EOF, or an unbounded write stream);
/// any supplied length, including zero, is a bound.
fn decode_read_length(has_len: bool, len: u64) -> Option<u64> {
    has_len.then_some(len)
}

/// Map the FFI directory-limit pair onto the core's optional batch bound.
///
/// A missing limit asks the guest for its default batch size; any supplied
/// limit, including zero, is passed through unchanged.
fn decode_dir_limit(has_limit: bool, limit: u32) -> Option<u32> {
    has_limit.then_some(limit)
}

/// Open a guest file and register an owned handle for it.
///
/// `opts_json` decodes the open options; a null pointer takes the all-unset
/// default. Success writes `{"handle":<u64>}`. The caller must eventually
/// release the returned id with `msb_fs_handle_close`. Local-owned sandboxes
/// only: the core rejects other backends with an unsupported-operation error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_fs_open_file(
    cancel_id: u64,
    handle: Handle,
    path: *const c_char,
    opts_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        let path = unsafe { cstr(path) }?;
        let opts = decode_open_options(opts_json)?;
        Ok(Box::pin(async move {
            let opened = sb
                .fs()
                .open_file(&path, opts.into())
                .await
                .map_err(FfiError::from)?;
            let registered = register_fs_handle(opened)?;
            Ok(format!(r#"{{"handle":{registered}}}"#))
        }))
    })
}

/// Open a guest directory and register an owned handle for it.
///
/// Success writes `{"handle":<u64>}`. The caller must eventually release the
/// returned id with `msb_fs_handle_close`. Local-owned sandboxes only: the
/// core rejects other backends and guests without descriptor-based directory
/// metadata with an unsupported-operation error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_fs_open_dir(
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
            let opened = sb
                .fs()
                .open_dir_with_descriptor_metadata(&path)
                .await
                .map_err(FfiError::from)?;
            let registered = register_fs_handle(opened)?;
            Ok(format!(r#"{{"handle":{registered}}}"#))
        }))
    })
}

/// Update metadata for a guest path.
///
/// `follow_symlink` selects the final symlink itself when false and its target
/// when true. `attrs_json` decodes the requested attributes; absent fields are
/// left unchanged, and a null pointer requests no attribute changes. The guest
/// still receives a `SetStat` with no attributes; the public Go zero-value
/// no-op shortcut is what avoids the call. Success writes `{"ok":true}`. Path
/// support and rejected values are the backend's decision; the guest error is
/// surfaced unchanged.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_fs_set_stat(
    cancel_id: u64,
    handle: Handle,
    path: *const c_char,
    follow_symlink: bool,
    attrs_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let sb = get(handle)?;
        let path = unsafe { cstr(path) }?;
        let attrs = decode_set_attrs(attrs_json)?;
        Ok(Box::pin(async move {
            sb.fs()
                .set_stat(&path, follow_symlink, attrs.into())
                .await
                .map_err(FfiError::from)?;
            Ok(r#"{"ok":true}"#.into())
        }))
    })
}

/// Close an owned filesystem handle. Synchronous, not cancellable.
///
/// The registry entry is removed even when the guest close fails, so the id
/// is invalid afterwards either way. An emptied slot (a concurrent close took
/// the handle first) reports success without contacting the guest. Success
/// writes `{"ok":true}`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_fs_handle_close(
    fs_handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run(buf, buf_len, || {
        if let Some(handle) = take_fs_handle(fs_handle)? {
            rt().block_on(handle.close()).map_err(FfiError::from)?;
        }
        Ok(r#"{"ok":true}"#.into())
    })
}

/// Stat the open entry of an owned filesystem handle.
///
/// Success writes the same metadata JSON as `msb_fs_stat`. The handle stays
/// registered.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_fs_handle_stat(
    cancel_id: u64,
    fs_handle: Handle,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    let result: Result<(), FfiError> = (|| {
        let json = with_fs_handle(cancel_id, fs_handle, |handle| {
            Box::pin(async move {
                let meta = handle.stat().await.map_err(FfiError::from)?;
                Ok(fs_metadata_json(&meta).to_string())
            })
        })?;
        write_output(buf, buf_len, &json)
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

/// Update metadata for an owned filesystem handle.
///
/// `attrs_json` decodes the requested attributes; absent fields are left
/// unchanged, and a null pointer requests no attribute changes. The guest
/// still receives a `SetStat` with no attributes; the public Go zero-value
/// no-op shortcut is what avoids the call. The handle stays registered.
/// Timestamp updates require a guest that applies them through the descriptor.
/// Success writes `{"ok":true}` and surfaces any guest rejection unchanged.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_fs_handle_set_stat(
    cancel_id: u64,
    fs_handle: Handle,
    attrs_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    let result: Result<(), FfiError> = (|| {
        let attrs = decode_set_attrs(attrs_json)?;
        with_fs_handle(cancel_id, fs_handle, |handle| {
            Box::pin(async move {
                handle
                    .set_stat_with_descriptor_times(attrs.into())
                    .await
                    .map_err(FfiError::from)
            })
        })?;
        write_output(buf, buf_len, r#"{"ok":true}"#)
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

/// Read bytes from an owned filesystem handle at an explicit offset.
///
/// `has_len == false` reads to EOF; any supplied length (including zero) is a
/// bounded read. The base64-encoded bytes are transferred through an
/// exact-size owned allocation so ranges larger than the legacy fixed buffer
/// work, and the caller must release them with `msb_agent_free_bytes`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_fs_handle_read_owned(
    cancel_id: u64,
    fs_handle: Handle,
    offset: u64,
    len: u64,
    has_len: bool,
    out_ptr: *mut *mut c_uchar,
    out_len: *mut usize,
) -> *mut c_char {
    let result: Result<(), FfiError> = (|| {
        if out_ptr.is_null() || out_len.is_null() {
            return Err(FfiError::invalid_argument("null output pointer argument"));
        }
        // Initialize both slots before any fallible work so errors never expose stale memory.
        unsafe {
            *out_ptr = std::ptr::null_mut();
            *out_len = 0;
        }
        let length = decode_read_length(has_len, len);
        let data = with_fs_handle(cancel_id, fs_handle, |handle| {
            Box::pin(async move { handle.read(offset, length).await.map_err(FfiError::from) })
        })?;
        let encoded = base64::engine::general_purpose::STANDARD.encode(&data);
        write_agent_bytes(
            format!(r#"{{"data_b64":"{encoded}"}}"#).into_bytes(),
            out_ptr,
            out_len,
        )
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

/// Read the next directory entries from an owned directory handle.
///
/// `has_limit == false` uses the guest default batch size; any supplied limit,
/// including zero, is passed through unchanged. Entries are serialized with
/// their full metadata and transferred through an exact-size owned allocation,
/// so a batch larger than the legacy fixed buffer still arrives intact. The
/// caller must release a successful response with `msb_agent_free_bytes`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_fs_handle_read_dir_owned(
    cancel_id: u64,
    fs_handle: Handle,
    limit: u32,
    has_limit: bool,
    out_ptr: *mut *mut c_uchar,
    out_len: *mut usize,
) -> *mut c_char {
    let result: Result<(), FfiError> = (|| {
        if out_ptr.is_null() || out_len.is_null() {
            return Err(FfiError::invalid_argument("null output pointer argument"));
        }
        // Initialize both slots before any fallible work so errors never expose stale memory.
        unsafe {
            *out_ptr = std::ptr::null_mut();
            *out_len = 0;
        }
        let limit = decode_dir_limit(has_limit, limit);
        let json = with_fs_handle(cancel_id, fs_handle, |handle| {
            Box::pin(async move {
                let entries = handle.read_dir(limit).await.map_err(FfiError::from)?;
                fs_list_metadata_json(&entries)
            })
        })?;
        write_agent_bytes(json.into_bytes(), out_ptr, out_len)
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

/// Write bytes to an owned filesystem handle at an explicit offset.
///
/// The base64 payload is decoded before the handle is looked up, so malformed
/// input is an invalid-argument error rather than a registry miss. Success
/// writes `{"ok":true}` and does not move a shared file position.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_fs_handle_write(
    cancel_id: u64,
    fs_handle: Handle,
    offset: u64,
    data_b64: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    let result: Result<(), FfiError> = (|| {
        let encoded = unsafe { cstr(data_b64) }?;
        let data = base64::engine::general_purpose::STANDARD
            .decode(encoded.as_bytes())
            .map_err(|e| FfiError::invalid_argument(format!("base64 decode: {e}")))?;
        with_fs_handle(cancel_id, fs_handle, |handle| {
            Box::pin(async move { handle.write(offset, data).await.map_err(FfiError::from) })
        })?;
        write_output(buf, buf_len, r#"{"ok":true}"#)
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

/// Open a streaming read from an owned filesystem handle at an explicit
/// offset.
///
/// `has_len == false` reads to EOF; any supplied length (including zero) bounds
/// the stream. The returned stream joins the existing read-stream registry, so
/// `msb_fs_read_stream_recv` and `msb_fs_read_stream_close` operate on it
/// unchanged. Success writes `{"stream_handle":<u64>}`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_fs_handle_read_stream(
    cancel_id: u64,
    fs_handle: Handle,
    offset: u64,
    len: u64,
    has_len: bool,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    let result: Result<(), FfiError> = (|| {
        let length = decode_read_length(has_len, len);
        let stream_handle = with_fs_handle(cancel_id, fs_handle, |handle| {
            Box::pin(async move {
                let stream = handle
                    .read_stream(offset, length)
                    .await
                    .map_err(FfiError::from)?;
                register_fs_read(stream)
            })
        })?;
        write_output(
            buf,
            buf_len,
            &format!(r#"{{"stream_handle":{stream_handle}}}"#),
        )
    })();
    cancel_unregister(cancel_id);
    match result {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => err_ptr(e),
    }
}

/// Open a streaming write from an owned filesystem handle at an explicit
/// offset.
///
/// `has_len == false` is unbounded; any supplied length (including zero) is a
/// bound. The returned sink joins the existing write-stream registry, so
/// `msb_fs_write_stream_write` and `msb_fs_write_stream_close` operate on it
/// unchanged. Success writes `{"stream_handle":<u64>}`; the caller must close
/// the stream to finalize the write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_fs_handle_write_stream(
    cancel_id: u64,
    fs_handle: Handle,
    offset: u64,
    len: u64,
    has_len: bool,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    let result: Result<(), FfiError> = (|| {
        let length = decode_read_length(has_len, len);
        let stream_handle = with_fs_handle(cancel_id, fs_handle, |handle| {
            Box::pin(async move {
                let sink = handle
                    .write_stream(offset, length)
                    .await
                    .map_err(FfiError::from)?;
                register_fs_write(sink)
            })
        })?;
        write_output(
            buf,
            buf_len,
            &format!(r#"{{"stream_handle":{stream_handle}}}"#),
        )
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
    use crate::error_kind;

    use super::*;

    /// `Result::unwrap` needs `FfiError: Debug`, which the FFI error does not
    /// implement. Unwrap the success while printing only its message.
    fn expect_ok<T>(result: Result<T, FfiError>) -> T {
        result.unwrap_or_else(|error| panic!("{}", error.message))
    }

    /// `Result::unwrap_err` needs `T: Debug`, which cannot hold for registry
    /// entries or slot guards holding a non-`Debug` `FsHandle`. Unwrap the
    /// error without formatting the success value.
    fn expect_error<T>(result: Result<T, FfiError>) -> FfiError {
        let Err(error) = result else {
            panic!("expected an error, found success");
        };
        error
    }

    #[test]
    fn open_options_decode_every_flag_and_optional_field() {
        let opts: GoFsOpenOptions = serde_json::from_str(
            r#"{"read":true,"write":true,"append":true,"create":true,"truncate":true,"create_new":true,"mode":420,"user":"1000:1000"}"#,
        )
        .unwrap();
        let core: FsOpenOptions = opts.into();
        assert!(
            core.read
                && core.write
                && core.append
                && core.create
                && core.truncate
                && core.create_new
        );
        assert_eq!(core.mode, Some(420));
        assert_eq!(core.user.as_deref(), Some("1000:1000"));
    }

    #[test]
    fn open_options_default_and_unknown_field_behavior() {
        let opts: GoFsOpenOptions = serde_json::from_str("{}").unwrap();
        let core: FsOpenOptions = opts.into();
        assert!(!core.read && !core.write && core.mode.is_none() && core.user.is_none());
        assert!(serde_json::from_str::<GoFsOpenOptions>(r#"{"nope":true}"#).is_err());
    }

    #[test]
    fn open_options_null_pointer_decodes_to_the_all_unset_default() {
        let opts = expect_ok(decode_open_options(std::ptr::null()));
        let core: FsOpenOptions = opts.into();
        assert!(
            !core.read
                && !core.write
                && !core.append
                && !core.create
                && !core.truncate
                && !core.create_new
        );
        assert!(core.mode.is_none());
        assert!(core.user.is_none());
    }

    #[test]
    fn open_options_invalid_json_is_an_invalid_argument_error() {
        let bad = std::ffi::CString::new("not json").unwrap();
        assert_eq!(
            expect_error(decode_open_options(bad.as_ptr())).kind,
            error_kind::INVALID_ARGUMENT
        );
    }

    #[test]
    fn set_attrs_decode_every_field() {
        let attrs: GoFsSetAttrs = serde_json::from_str(
            r#"{"mode":420,"uid":1234,"gid":5678,"size":42,"atime":1700000000,"mtime":1700000050}"#,
        )
        .unwrap();
        let core: FsSetAttrs = attrs.into();
        assert_eq!(core.mode, Some(420));
        assert_eq!(core.uid, Some(1234));
        assert_eq!(core.gid, Some(5678));
        assert_eq!(core.size, Some(42));
        assert_eq!(core.atime, Some(1_700_000_000));
        assert_eq!(core.mtime, Some(1_700_000_050));
    }

    #[test]
    fn set_attrs_default_and_unknown_field_behavior() {
        let attrs: GoFsSetAttrs = serde_json::from_str("{}").unwrap();
        let core: FsSetAttrs = attrs.into();
        assert!(core.mode.is_none());
        assert!(core.uid.is_none());
        assert!(core.gid.is_none());
        assert!(core.size.is_none());
        assert!(core.atime.is_none());
        assert!(core.mtime.is_none());
        assert!(serde_json::from_str::<GoFsSetAttrs>(r#"{"path":"/tmp/x"}"#).is_err());
    }

    #[test]
    fn set_attrs_null_pointer_decodes_to_the_empty_default() {
        let attrs = expect_ok(decode_set_attrs(std::ptr::null()));
        let core: FsSetAttrs = attrs.into();
        assert!(core.mode.is_none());
        assert!(core.uid.is_none());
        assert!(core.gid.is_none());
        assert!(core.size.is_none());
        assert!(core.atime.is_none());
        assert!(core.mtime.is_none());
    }

    #[test]
    fn set_attrs_invalid_json_is_an_invalid_argument_error() {
        let bad = std::ffi::CString::new("not json").unwrap();
        assert_eq!(
            expect_error(decode_set_attrs(bad.as_ptr())).kind,
            error_kind::INVALID_ARGUMENT
        );
    }

    #[test]
    fn read_length_maps_absent_to_none_and_zero_to_a_bound() {
        assert_eq!(decode_read_length(false, 0), None);
        assert_eq!(decode_read_length(false, 42), None);
        assert_eq!(decode_read_length(true, 0), Some(0));
        assert_eq!(decode_read_length(true, 7), Some(7));
    }

    #[test]
    fn dir_limit_maps_absent_to_none_and_preserves_supplied_zero() {
        assert_eq!(decode_dir_limit(false, 0), None);
        assert_eq!(decode_dir_limit(false, 42), None);
        assert_eq!(decode_dir_limit(true, 0), Some(0));
        assert_eq!(decode_dir_limit(true, 7), Some(7));
    }

    #[test]
    fn stale_and_closed_registry_slots_are_invalid_handles() {
        let absent = expect_error(get_fs_handle(9_999_999));
        assert_eq!(absent.kind, error_kind::INVALID_HANDLE);
        assert_eq!(absent.message, "unknown filesystem handle: 9999999");
        fs_handle_registry()
            .write()
            .unwrap()
            .insert(4242, Arc::new(Mutex::new(None)));
        let entry = expect_ok(get_fs_handle(4242));
        assert!(entry.try_lock().unwrap().is_none());
        assert!(expect_ok(take_fs_handle(4242)).is_none());
        assert!(get_fs_handle(4242).is_err());
    }

    #[test]
    fn taking_an_unknown_handle_is_an_invalid_handle_error() {
        assert_eq!(
            expect_error(take_fs_handle(9_999_998)).kind,
            error_kind::INVALID_HANDLE
        );
    }

    #[test]
    fn operations_on_an_emptied_slot_report_invalid_handle() {
        fs_handle_registry()
            .write()
            .unwrap()
            .insert(4243, Arc::new(Mutex::new(None)));
        let cancel = unsafe { crate::msb_cancel_alloc() };
        let error = expect_error(with_fs_handle::<()>(cancel, 4243, |handle| {
            Box::pin(async move {
                let _ = handle;
                Ok(())
            })
        }));
        crate::cancel_unregister(cancel);
        assert_eq!(error.kind, error_kind::INVALID_HANDLE);
        assert_eq!(error.message, "unknown filesystem handle: 4243");
        assert!(expect_ok(take_fs_handle(4243)).is_none());
    }

    #[test]
    fn a_held_slot_reports_busy_instead_of_waiting() {
        let entry = Arc::new(Mutex::new(None));
        let _held = entry.lock().unwrap();
        assert_eq!(
            expect_error(lock_fs_slot(&entry)).kind,
            error_kind::INTERNAL
        );
    }

    #[test]
    fn a_busy_close_still_removes_the_registry_entry() {
        let entry = Arc::new(Mutex::new(None));
        let _held = entry.lock().unwrap();
        fs_handle_registry()
            .write()
            .unwrap()
            .insert(4245, entry.clone());
        let busy = expect_error(take_fs_handle(4245));
        assert_eq!(busy.kind, error_kind::INTERNAL);
        assert!(busy.message.contains("busy"));
        // The entry is gone even though the close could not take the slot,
        // so the id cannot be reused and no registry entry outlives the call.
        assert!(get_fs_handle(4245).is_err());
    }

    #[test]
    fn write_rejects_malformed_base64_before_the_handle_lookup() {
        let data = std::ffi::CString::new("not base64").unwrap();
        let failure = unsafe {
            msb_fs_handle_write(
                9_999_997,
                9_999_997,
                0,
                data.as_ptr(),
                std::ptr::null_mut(),
                0,
            )
        };
        let message = unsafe { std::ffi::CStr::from_ptr(failure) }
            .to_str()
            .unwrap()
            .to_owned();
        unsafe { crate::msb_free_string(failure) };

        let error: serde_json::Value = serde_json::from_str(&message).unwrap();
        assert_eq!(error["kind"], error_kind::INVALID_ARGUMENT);
        assert!(
            error["message"]
                .as_str()
                .unwrap()
                .starts_with("base64 decode: ")
        );
    }
}
