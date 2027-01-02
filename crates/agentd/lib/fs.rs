//! Guest-side filesystem operation handlers.
//!
//! Handles `core.fs.*` protocol messages by performing filesystem operations
//! using `std::fs` and `tokio::fs`, then sending responses back to the host.

use std::collections::HashMap;
use std::ffi::{CStr, CString, OsStr};
use std::fmt::Display;
use std::io::{IoSlice, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use bytes::Bytes;
use microsandbox_protocol::ProtocolResult;
use microsandbox_protocol::bulk::{
    BULK_FLOW_MASK_GUEST_TO_HOST, BULK_FLOW_MASK_HOST_TO_GUEST, BULK_PROTOCOL_VERSION,
    BulkAccepted, BulkCredit, BulkFinish, BulkFlow, BulkKind, BulkOffer, BulkReceiveState,
    BulkRecord, BulkSendState, DEFAULT_FILESYSTEM_BULK_RECORD_PAYLOAD,
    DEFAULT_FILESYSTEM_BULK_WINDOW,
};
use microsandbox_protocol::codec;
use microsandbox_protocol::fs::{
    FS_CHUNK_SIZE, FS_ERROR_CODES_PROTOCOL_VERSION, FS_INLINE_MAX_BYTES, FsData, FsEntryInfo,
    FsErrorKind, FsOp, FsOpenOptions, FsReadFileRequest, FsRequest, FsResponse, FsResponseData,
    FsSetAttrs, FsWriteFileRequest,
};
use microsandbox_protocol::message::{Message, MessageType};
use microsandbox_protocol::transport::relay_client_slot;
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;

use crate::error::AgentdError;
use crate::serial::InputCharge;
use crate::session::{
    BulkSessionOutput, RawActivity, RawSessionCompletion, RawSessionOutput, SessionOutput,
    SessionOutputPermit, SessionOutputSender, errno_name,
};

use self::remove_tree::remove_dir_tree;

mod remove_tree;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Default maximum number of entries returned by one `ReadDir` request.
const DEFAULT_READ_DIR_LIMIT: u32 = 128;

/// Maximum number of open filesystem handles owned by one relay client.
const MAX_OPEN_HANDLES_PER_OWNER: usize = 1024;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Mutable filesystem protocol state held by agentd.
#[derive(Default)]
pub struct FsState {
    next_handle: u64,
    handles: HashMap<u64, FsHandleEntry>,
    active_inline_writes: Arc<AtomicUsize>,
}

/// Keeps the checkpoint write gate raised until a queued or blocking inline write exits.
struct InlineWriteGuard(Arc<AtomicUsize>);

/// Sets its flag when dropped. Aborting a task drops its future but cannot stop a blocking closure
/// it started, so the closure polls this flag instead.
struct CancelOnDrop(Arc<AtomicBool>);

/// Tracks an in-progress streaming write operation.
pub struct FsWriteSession {
    owner_id: u32,
    protocol_version: u8,
    handle: u64,
    file: Arc<Mutex<tokio::fs::File>>,
    offset: u64,
    append: bool,
    expected_len: Option<u64>,
    written: u64,
    bulk: Option<BulkReceiveState>,
}

/// Tracks an in-progress asynchronous filesystem task (streaming read, inline file op or recursive
/// directory removal).
pub struct FsReadSession {
    owner_id: u32,
    handle: u64,
    task: JoinHandle<()>,
    credit_tx: Option<watch::Sender<Option<BulkCredit>>>,
}

/// A filesystem stream session started by a request.
pub enum FsStreamSession {
    /// Background read, inline file or recursive removal task.
    Read(FsReadSession),

    /// Write stream awaiting `FsData` chunks.
    Write(FsWriteSession),
}

enum FsHandleEntry {
    File {
        owner_id: u32,
        file: Arc<Mutex<tokio::fs::File>>,
        read: bool,
        write: bool,
        append: bool,
        path: String,
    },
    Dir {
        owner_id: u32,
        dir: Arc<DirHandle>,
        path: String,
    },
}

/// Metadata and cursor state anchored to one opened directory descriptor.
struct DirHandle {
    fd: Arc<std::fs::File>,
    stream: Arc<StdMutex<DirStream>>,
}

/// `DIR*` cursor created from a duplicate of the handle descriptor.
struct DirStream {
    ptr: *mut libc::DIR,
}

/// A failed filesystem step: the message sent to the host plus its OS classification.
#[derive(Debug)]
struct FsFailure {
    message: String,
    kind: Option<FsErrorKind>,
    errno: Option<i32>,
}

impl FsFailure {
    /// Describes `error` as `"{stage}: {error}"` and classifies it.
    fn io(stage: &str, error: impl Into<std::io::Error> + Display) -> Self {
        let message = format!("{stage}: {error}");
        Self {
            message,
            ..Self::from(error.into())
        }
    }

    /// Prefixes the message with `stage`, keeping the classification.
    fn context(self, stage: &str) -> Self {
        Self {
            message: format!("{stage}: {}", self.message),
            ..self
        }
    }
}

impl From<String> for FsFailure {
    /// Wraps a failure that did not come from the OS, such as an invalid handle.
    fn from(message: String) -> Self {
        Self {
            message,
            kind: None,
            errno: None,
        }
    }
}

impl From<std::io::Error> for FsFailure {
    fn from(error: std::io::Error) -> Self {
        Self {
            message: error.to_string(),
            kind: Some(classify_io_error(&error)),
            errno: error.raw_os_error(),
        }
    }
}

impl From<AgentdError> for FsFailure {
    /// Keeps the message and classifies errors that carry an OS error.
    fn from(error: AgentdError) -> Self {
        let message = error.to_string();
        let source = match error {
            AgentdError::AccountLookup { source, .. } | AgentdError::Io(source) => source,
            AgentdError::Nix(errno) => errno.into(),
            _ => return Self::from(message),
        };
        Self {
            message,
            ..Self::from(source)
        }
    }
}

impl DirHandle {
    fn open(path: &str) -> Result<Self, FsFailure> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(path)
            .map_err(|e| FsFailure::io("opendir", e))?;
        let dup = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if dup < 0 {
            return Err(FsFailure::io("opendir", std::io::Error::last_os_error()));
        }
        let stream = DirStream::from_fd(unsafe { OwnedFd::from_raw_fd(dup) })
            .map_err(|e| FsFailure::io("opendir", e))?;
        Ok(Self {
            fd: Arc::new(file),
            stream: Arc::new(StdMutex::new(stream)),
        })
    }

    fn entries(&self, base_path: &str, limit: usize) -> Result<Vec<FsEntryInfo>, FsFailure> {
        let mut stream = self
            .stream
            .lock()
            .map_err(|_| "directory cursor lock poisoned".to_owned())?;
        let dir_fd = self.fd.as_raw_fd();
        let mut entries = Vec::new();

        while entries.len() < limit {
            let Some((name, _)) = next_dir_name(&mut stream)? else {
                break;
            };
            let display = Path::new(base_path)
                .join(OsStr::from_bytes(&name))
                .to_string_lossy()
                .into_owned();
            let c_name = CString::new(name).map_err(|e| FsFailure::io("readdir entry name", e))?;
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            let rc = unsafe {
                libc::fstatat(
                    dir_fd,
                    c_name.as_ptr(),
                    &mut stat,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if rc == 0 {
                entries.push(stat_to_entry_info(&display, &stat));
            } else {
                entries.push(unknown_entry_info(&display));
            }
        }
        Ok(entries)
    }
}

impl DirStream {
    /// Takes ownership of `fd`, which is closed if the stream cannot be created.
    fn from_fd(fd: OwnedFd) -> std::io::Result<Self> {
        let ptr = unsafe { libc::fdopendir(fd.as_raw_fd()) };
        if ptr.is_null() {
            return Err(std::io::Error::last_os_error());
        }

        // The stream owns the descriptor from here on; `closedir` releases it.
        let _ = fd.into_raw_fd();
        Ok(Self { ptr })
    }

    /// Descriptor the stream reads from, valid while the stream is open.
    fn fd(&self) -> RawFd {
        unsafe { libc::dirfd(self.ptr) }
    }
}

impl Drop for DirStream {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                libc::closedir(self.ptr);
            }
        }
    }
}

// SAFETY: a handle's cursor is only reached through its mutex, which serializes access, and the
// recursive removal traversal never shares its streams between threads.
unsafe impl Send for DirStream {}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl FsState {
    /// Returns whether any queued or running inline `FsWriteFile` or recursive `RemoveDir` task may
    /// still touch disk.
    pub fn has_active_inline_writes(&self) -> bool {
        self.active_inline_writes.load(Ordering::Acquire) != 0
    }

    /// Close handles opened by a disconnected relay client.
    pub fn close_owner_range(&mut self, id_start: u32, id_end_exclusive: u32) {
        self.handles.retain(|_, handle| {
            let owner_id = handle.owner_id();
            owner_id < id_start || owner_id >= id_end_exclusive
        });
    }

    /// Close all handles.
    pub fn clear(&mut self) {
        self.handles.clear();
    }

    fn insert_file(
        &mut self,
        owner_id: u32,
        file: tokio::fs::File,
        read: bool,
        write: bool,
        append: bool,
        path: String,
    ) -> Result<u64, String> {
        self.enforce_owner_limit(owner_id)?;
        let handle = self.alloc_handle();
        self.handles.insert(
            handle,
            FsHandleEntry::File {
                owner_id,
                file: Arc::new(Mutex::new(file)),
                read,
                write,
                append,
                path,
            },
        );
        Ok(handle)
    }

    fn insert_dir(&mut self, owner_id: u32, dir: DirHandle, path: String) -> Result<u64, String> {
        self.enforce_owner_limit(owner_id)?;
        let handle = self.alloc_handle();
        self.handles.insert(
            handle,
            FsHandleEntry::Dir {
                owner_id,
                dir: Arc::new(dir),
                path,
            },
        );
        Ok(handle)
    }

    fn close_handle(&mut self, caller_id: u32, handle: u64) -> Result<FsHandleEntry, String> {
        if let Some(entry) = self.handles.get(&handle) {
            entry.ensure_owner(handle, caller_id)?;
        }
        self.handles
            .remove(&handle)
            .ok_or_else(|| format!("invalid handle: {handle}"))
    }

    fn file(
        &self,
        caller_id: u32,
        handle: u64,
        need_read: bool,
        need_write: bool,
    ) -> Result<(Arc<Mutex<tokio::fs::File>>, bool, String), String> {
        match self.handles.get(&handle) {
            Some(FsHandleEntry::File {
                file,
                read,
                write,
                append,
                path,
                ..
            }) => {
                self.handles
                    .get(&handle)
                    .expect("entry just matched")
                    .ensure_owner(handle, caller_id)?;
                if need_read && !read {
                    return Err(format!("handle {handle} is not open for reading"));
                }
                if need_write && !write && !append {
                    return Err(format!("handle {handle} is not open for writing"));
                }
                Ok((Arc::clone(file), *append, path.clone()))
            }
            Some(FsHandleEntry::Dir { .. }) => Err(format!("handle {handle} is a directory")),
            None => Err(format!("invalid handle: {handle}")),
        }
    }

    fn dir(&self, caller_id: u32, handle: u64) -> Result<(Arc<DirHandle>, String), String> {
        match self.handles.get(&handle) {
            Some(FsHandleEntry::Dir { dir, path, .. }) => {
                self.handles
                    .get(&handle)
                    .expect("entry just matched")
                    .ensure_owner(handle, caller_id)?;
                Ok((Arc::clone(dir), path.clone()))
            }
            Some(FsHandleEntry::File { .. }) => Err(format!("handle {handle} is a file")),
            None => Err(format!("invalid handle: {handle}")),
        }
    }

    fn alloc_handle(&mut self) -> u64 {
        self.next_handle = self.next_handle.wrapping_add(1).max(1);
        while self.handles.contains_key(&self.next_handle) {
            self.next_handle = self.next_handle.wrapping_add(1).max(1);
        }
        self.next_handle
    }

    fn enforce_owner_limit(&self, owner_id: u32) -> Result<(), String> {
        let count = self
            .handles
            .values()
            .filter(|entry| same_relay_client(entry.owner_id(), owner_id))
            .count();
        if count >= MAX_OPEN_HANDLES_PER_OWNER {
            return Err(format!(
                "too many open filesystem handles for relay client: {count}"
            ));
        }
        Ok(())
    }
}

impl FsHandleEntry {
    fn owner_id(&self) -> u32 {
        match self {
            Self::File { owner_id, .. } | Self::Dir { owner_id, .. } => *owner_id,
        }
    }

    fn ensure_owner(&self, handle: u64, caller_id: u32) -> Result<(), String> {
        if same_relay_client(self.owner_id(), caller_id) {
            Ok(())
        } else {
            Err(format!(
                "handle {handle} is owned by a different relay client"
            ))
        }
    }
}

impl InlineWriteGuard {
    fn acquire(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(counter)
    }
}

impl Drop for InlineWriteGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

impl FsReadSession {
    /// Correlation ID whose relay client owns this read stream.
    pub fn owner_id(&self) -> u32 {
        self.owner_id
    }

    /// Filesystem handle being read.
    pub fn handle(&self) -> u64 {
        self.handle
    }

    /// Abort the background read task.
    pub fn abort(self) {
        self.task.abort();
    }

    /// Delivers the latest absolute credit update to a generation-8 read task.
    pub fn apply_credit(&self, credit: BulkCredit) -> Result<(), String> {
        let Some(tx) = &self.credit_tx else {
            return Err("filesystem read session is not using raw bulk".into());
        };
        if credit.kind != BulkKind::Filesystem || credit.flow != BulkFlow::GuestToHost {
            return Err("filesystem read received credit for another kind or flow".into());
        }
        tx.send_replace(Some(credit));
        Ok(())
    }

    /// Whether this read session negotiated generation-8 raw bulk.
    pub fn is_bulk(&self) -> bool {
        self.credit_tx.is_some()
    }
}

impl FsWriteSession {
    /// Correlation ID whose relay client owns this write stream.
    pub fn owner_id(&self) -> u32 {
        self.owner_id
    }

    /// Filesystem handle being written.
    pub fn handle(&self) -> u64 {
        self.handle
    }

    /// Whether this write session negotiated generation-8 raw bulk.
    pub fn is_bulk(&self) -> bool {
        self.bulk.is_some()
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn same_relay_client(left: u32, right: u32) -> bool {
    relay_client_slot(left).is_some_and(|left| Some(left) == relay_client_slot(right))
}

/// Handles an incoming `FsRequest` message.
pub async fn handle_fs_request(
    id: u32,
    protocol_version: u8,
    req: FsRequest,
    state: &mut FsState,
    out_buf: &mut Vec<u8>,
    session_tx: &SessionOutputSender,
) -> Result<Option<FsStreamSession>, String> {
    let FsRequest { op, bulk } = req;
    if bulk.is_some() && protocol_version < BULK_PROTOCOL_VERSION {
        encode_response(
            id,
            protocol_version,
            error_response(format!(
                "raw bulk offer requires protocol generation {BULK_PROTOCOL_VERSION}"
            )),
            out_buf,
        )?;
        return Ok(None);
    }
    if bulk.is_some() && !matches!(&op, FsOp::Read { .. } | FsOp::Write { .. }) {
        encode_response(
            id,
            protocol_version,
            error_response("raw bulk is only valid for streaming reads and writes".to_owned()),
            out_buf,
        )?;
        return Ok(None);
    }

    match op {
        FsOp::RealPath { path } => {
            let resp = handle_realpath(&path).await;
            encode_response(id, protocol_version, resp, out_buf)?;
            Ok(None)
        }
        FsOp::Stat {
            path,
            follow_symlink,
        } => {
            let resp = handle_stat(&path, follow_symlink).await;
            encode_response(id, protocol_version, resp, out_buf)?;
            Ok(None)
        }
        FsOp::SetStat {
            path,
            follow_symlink,
            attrs,
        } => {
            let resp = handle_setstat(&path, follow_symlink, attrs).await;
            encode_response(id, protocol_version, resp, out_buf)?;
            Ok(None)
        }
        FsOp::List { path } => {
            let resp = handle_list(&path).await;
            encode_response(id, protocol_version, resp, out_buf)?;
            Ok(None)
        }
        FsOp::ReadLink { path } => {
            let resp = handle_readlink(&path).await;
            encode_response(id, protocol_version, resp, out_buf)?;
            Ok(None)
        }
        FsOp::Symlink {
            target,
            link_path,
            user,
        } => {
            let resp = handle_symlink(&target, &link_path, user).await;
            encode_response(id, protocol_version, resp, out_buf)?;
            Ok(None)
        }
        FsOp::Mkdir { path, mode, user } => {
            let resp = handle_mkdir(&path, mode, user).await;
            encode_response(id, protocol_version, resp, out_buf)?;
            Ok(None)
        }
        FsOp::Remove { path } => {
            let resp = handle_remove(&path).await;
            encode_response(id, protocol_version, resp, out_buf)?;
            Ok(None)
        }
        FsOp::RemoveDir {
            path,
            recursive: true,
        } => Ok(Some(FsStreamSession::Read(handle_remove_dir_tree(
            id,
            protocol_version,
            path,
            state,
            session_tx,
        )))),
        FsOp::RemoveDir {
            path,
            recursive: false,
        } => {
            let resp = handle_remove_dir(&path).await;
            encode_response(id, protocol_version, resp, out_buf)?;
            Ok(None)
        }
        FsOp::Copy { src, dst } => {
            let resp = handle_copy(&src, &dst).await;
            encode_response(id, protocol_version, resp, out_buf)?;
            Ok(None)
        }
        FsOp::Rename { src, dst } => {
            let resp = handle_rename(&src, &dst).await;
            encode_response(id, protocol_version, resp, out_buf)?;
            Ok(None)
        }
        FsOp::OpenFile { path, options } => {
            let resp = handle_open_file(id, state, &path, options).await;
            encode_response(id, protocol_version, resp, out_buf)?;
            Ok(None)
        }
        FsOp::OpenDir { path } => {
            let resp = handle_open_dir(id, state, &path).await;
            encode_response(id, protocol_version, resp, out_buf)?;
            Ok(None)
        }
        FsOp::CloseHandle { handle } => {
            let resp = handle_close_handle(id, state, handle).await;
            encode_response(id, protocol_version, resp, out_buf)?;
            Ok(None)
        }
        FsOp::Read {
            handle,
            offset,
            len,
        } => match state.file(id, handle, true, false) {
            Ok((file, _, _)) => {
                let tx = session_tx.clone();
                let (task, credit_tx) = match bulk {
                    Some(offer) => {
                        let accepted = accept_fs_read_offer(offer)?;
                        encode_control(MessageType::BulkAccepted, id, &accepted, out_buf)?;
                        let sender = BulkSendState::new(
                            BulkKind::Filesystem,
                            BulkFlow::GuestToHost,
                            accepted.max_record_payload,
                            accepted.guest_to_host_credit_limit,
                        )
                        .map_err(|error| format!("accept read bulk state: {error}"))?;
                        let (credit_tx, credit_rx) = watch::channel(None);
                        let task = tokio::spawn(async move {
                            handle_bulk_read_stream(
                                id,
                                protocol_version,
                                file,
                                offset,
                                len,
                                sender,
                                credit_rx,
                                &tx,
                            )
                            .await;
                        });
                        (task, Some(credit_tx))
                    }
                    None => {
                        let task = tokio::spawn(async move {
                            handle_read_stream(id, protocol_version, file, offset, len, &tx).await;
                        });
                        (task, None)
                    }
                };
                Ok(Some(FsStreamSession::Read(FsReadSession {
                    owner_id: id,
                    handle,
                    task,
                    credit_tx,
                })))
            }
            Err(e) => {
                encode_response(
                    id,
                    protocol_version,
                    error_response(format!("read: {e}")),
                    out_buf,
                )?;
                Ok(None)
            }
        },
        FsOp::Write {
            handle,
            offset,
            len,
        } => match state.file(id, handle, false, true) {
            Ok((file, append, _)) => {
                let bulk = match bulk {
                    Some(offer) => {
                        let accepted = accept_fs_write_offer(offer)?;
                        encode_control(MessageType::BulkAccepted, id, &accepted, out_buf)?;
                        Some(
                            BulkReceiveState::new(
                                BulkKind::Filesystem,
                                BulkFlow::HostToGuest,
                                accepted.max_record_payload,
                                accepted.host_to_guest_credit_limit,
                                DEFAULT_FILESYSTEM_BULK_WINDOW,
                            )
                            .map_err(|error| format!("accept write bulk state: {error}"))?,
                        )
                    }
                    None => None,
                };
                Ok(Some(FsStreamSession::Write(FsWriteSession {
                    owner_id: id,
                    protocol_version,
                    handle,
                    file,
                    offset,
                    append,
                    expected_len: len,
                    written: 0,
                    bulk,
                })))
            }
            Err(e) => {
                encode_response(
                    id,
                    protocol_version,
                    error_response(format!("write: {e}")),
                    out_buf,
                )?;
                Ok(None)
            }
        },
        FsOp::ReadDir { handle, limit } => {
            let resp = handle_read_dir(id, state, handle, limit).await;
            encode_response(id, protocol_version, resp, out_buf)?;
            Ok(None)
        }
        FsOp::FStat { handle } => {
            let resp = handle_fstat(id, state, handle).await;
            encode_response(id, protocol_version, resp, out_buf)?;
            Ok(None)
        }
        FsOp::FSetStat { handle, attrs } => {
            let resp = handle_fsetstat(id, state, handle, attrs).await;
            encode_response(id, protocol_version, resp, out_buf)?;
            Ok(None)
        }
    }
}

/// Handles an incoming generation-12 `FsReadFile` message in a tracked session task.
pub(crate) fn handle_read_file(
    id: u32,
    protocol_version: u8,
    req: FsReadFileRequest,
    session_tx: &SessionOutputSender,
) -> FsReadSession {
    let FsReadFileRequest { path, max_bytes } = req;
    let tx = session_tx.clone();
    let task = tokio::spawn(async move {
        let reserved_bytes =
            (max_bytes.min(FS_INLINE_MAX_BYTES as u64) as usize).saturating_add(4096);
        let Some(permit) = tx.reserve(reserved_bytes).await else {
            return;
        };
        let (resp, fs_bytes) = read_file_inline(&path, max_bytes).await;
        send_inline_fs_response(
            id,
            protocol_version,
            resp,
            fs_bytes,
            &tx,
            permit,
            reserved_bytes,
        )
        .await;
    });
    FsReadSession {
        owner_id: id,
        handle: 0,
        task,
        credit_tx: None,
    }
}

/// Handles an incoming generation-12 `FsWriteFile` message in a tracked session task.
///
/// Retains the bulk-lane `input_charge` until the blocking write finishes and tracks
/// the write in `state.active_inline_writes` so checkpoint freeze knows whether an
/// inline write is still in flight.
pub(crate) fn handle_write_file(
    id: u32,
    protocol_version: u8,
    req: FsWriteFileRequest,
    state: &FsState,
    out_buf: &mut Vec<u8>,
    session_tx: &SessionOutputSender,
    input_charge: Option<InputCharge>,
) -> Result<Option<FsReadSession>, String> {
    let FsWriteFileRequest { path, data } = req;
    if data.len() > FS_INLINE_MAX_BYTES {
        encode_response(
            id,
            protocol_version,
            error_response(format!(
                "write_file: payload of {} bytes exceeds inline limit of {FS_INLINE_MAX_BYTES} bytes",
                data.len()
            )),
            out_buf,
        )?;
        return Ok(None);
    }

    let write_guard = InlineWriteGuard::acquire(Arc::clone(&state.active_inline_writes));
    let tx = session_tx.clone();
    let task = tokio::spawn(async move {
        let reserved_bytes = 4096;
        let Some(permit) = tx.reserve(reserved_bytes).await else {
            return;
        };
        let (resp, fs_bytes) =
            write_file_inline(&path, data, Some(write_guard), input_charge).await;
        send_inline_fs_response(
            id,
            protocol_version,
            resp,
            fs_bytes,
            &tx,
            permit,
            reserved_bytes,
        )
        .await;
    });
    Ok(Some(FsReadSession {
        owner_id: id,
        handle: 0,
        task,
        credit_tx: None,
    }))
}

/// Handles a recursive `RemoveDir` in a tracked session task, so a large tree does not hold up
/// other requests.
///
/// Aborting the session, as happens when its relay client disconnects, stops the traversal at the
/// next entry and leaves the rest of the tree in place. The removal counts towards
/// `state.active_inline_writes` until the traversal exits, so checkpoint freeze knows whether it
/// may still touch disk.
fn handle_remove_dir_tree(
    id: u32,
    protocol_version: u8,
    path: String,
    state: &FsState,
    session_tx: &SessionOutputSender,
) -> FsReadSession {
    let write_guard = InlineWriteGuard::acquire(Arc::clone(&state.active_inline_writes));
    let tx = session_tx.clone();
    let task = tokio::spawn(async move {
        let reserved_bytes = 4096;
        let Some(permit) = tx.reserve(reserved_bytes).await else {
            return;
        };

        let cancelled = Arc::new(AtomicBool::new(false));
        let _cancel = CancelOnDrop(Arc::clone(&cancelled));
        let result = tokio::task::spawn_blocking(move || {
            let _write_guard = write_guard;
            remove_dir_tree(Path::new(&path), || cancelled.load(Ordering::Acquire))
        })
        .await;

        let resp = match result {
            Ok(Ok(())) => ok_response(None),
            Ok(Err(e)) => error_response(FsFailure::io("remove_dir", e)),
            Err(e) => error_response(FsFailure::io("remove_dir task", e)),
        };
        send_inline_fs_response(id, protocol_version, resp, 0, &tx, permit, reserved_bytes).await;
    });
    FsReadSession {
        owner_id: id,
        handle: 0,
        task,
        credit_tx: None,
    }
}

/// Handles an incoming `FsData` message for a streaming write session.
///
/// If `data` is empty, the file is flushed and a terminal `FsResponse` is sent.
/// Returns `true` if the session should be removed (EOF received).
pub async fn handle_fs_data(
    id: u32,
    data: FsData,
    session: &mut FsWriteSession,
    out_buf: &mut Vec<u8>,
) -> Result<bool, String> {
    if session.bulk.is_some() {
        encode_response(
            id,
            session.protocol_version,
            error_response("CBOR filesystem data is invalid after raw bulk acceptance".to_owned()),
            out_buf,
        )?;
        return Ok(true);
    }
    if data.data.is_empty() {
        if let Some(expected) = session.expected_len
            && session.written != expected
        {
            let resp = error_response(format!(
                "write length mismatch: expected {expected}, wrote {}",
                session.written
            ));
            encode_response(id, session.protocol_version, resp, out_buf)?;
            return Ok(true);
        }

        if let Some(expected) = session.expected_len {
            let next_written = session.written.saturating_add(data.data.len() as u64);
            if next_written > expected {
                let resp = error_response(format!(
                    "write length mismatch: expected {expected}, received at least {next_written}"
                ));
                encode_response(id, session.protocol_version, resp, out_buf)?;
                return Ok(true);
            }
        }

        let mut file = session.file.lock().await;
        if let Err(e) = file.flush().await {
            encode_response(
                id,
                session.protocol_version,
                error_response(FsFailure::io("flush", e)),
                out_buf,
            )?;
            return Ok(true);
        }

        encode_response(id, session.protocol_version, ok_response(None), out_buf)?;
        Ok(true)
    } else {
        let mut file = session.file.lock().await;
        if !session.append
            && let Err(e) = file.seek(std::io::SeekFrom::Start(session.offset)).await
        {
            encode_response(
                id,
                session.protocol_version,
                error_response(FsFailure::io("seek", e)),
                out_buf,
            )?;
            return Ok(true);
        }
        if let Err(e) = file.write_all(&data.data).await {
            encode_response(
                id,
                session.protocol_version,
                error_response(FsFailure::io("write", e)),
                out_buf,
            )?;
            return Ok(true);
        }
        session.offset = session.offset.saturating_add(data.data.len() as u64);
        session.written = session.written.saturating_add(data.data.len() as u64);
        Ok(false)
    }
}

/// Handles one generation-8 raw record for a filesystem write correlation.
pub async fn handle_fs_bulk_record(
    id: u32,
    record: &BulkRecord,
    session: &mut FsWriteSession,
    out_buf: &mut Vec<u8>,
) -> Result<bool, String> {
    handle_fs_bulk_records(id, std::slice::from_ref(record), session, out_buf).await
}

/// Handles a bounded contiguous batch of generation-8 filesystem records.
///
/// The protocol still validates and accounts for each wire record independently. Coalescing only
/// changes the local filesystem effect: one lock, one seek and a vectored write replace multiple
/// blocking-file tasks when a peer negotiates records below the current filesystem default.
pub async fn handle_fs_bulk_records(
    id: u32,
    records: &[BulkRecord],
    session: &mut FsWriteSession,
    out_buf: &mut Vec<u8>,
) -> Result<bool, String> {
    if records.is_empty() {
        return Err("filesystem bulk record batch is empty".into());
    }

    let mut final_end = session.written;
    let mut payload_bytes = 0usize;
    {
        let Some(receiver) = session.bulk.as_mut() else {
            return Err("raw bulk record sent to a generation-6 filesystem write".into());
        };
        for record in records {
            final_end = receiver
                .accept_record(record)
                .map_err(|error| format!("invalid filesystem bulk record: {error}"))?;
            payload_bytes = payload_bytes
                .checked_add(record.payload.len())
                .ok_or_else(|| "filesystem bulk batch byte count overflowed usize".to_string())?;

            if let Some(expected) = session.expected_len
                && final_end > expected
            {
                encode_response(
                    id,
                    session.protocol_version,
                    error_response(format!(
                        "write length mismatch: expected {expected}, received at least {final_end}"
                    )),
                    out_buf,
                )?;
                return Ok(true);
            }
        }
    }

    let mut file = session.file.lock().await;
    if !session.append
        && let Err(error) = file.seek(std::io::SeekFrom::Start(session.offset)).await
    {
        encode_response(
            id,
            session.protocol_version,
            error_response(FsFailure::io("seek", error)),
            out_buf,
        )?;
        return Ok(true);
    }
    if let Err(error) = write_bulk_payloads_vectored(&mut file, records).await {
        encode_response(
            id,
            session.protocol_version,
            error_response(FsFailure::io("write", error)),
            out_buf,
        )?;
        return Ok(true);
    }
    drop(file);

    session.offset = session.offset.saturating_add(payload_bytes as u64);
    session.written = final_end;
    let receiver = session
        .bulk
        .as_mut()
        .expect("bulk receiver was validated before the filesystem write");
    if let Some(credit) = receiver
        .consume(final_end)
        .map_err(|error| format!("advance filesystem bulk credit: {error}"))?
    {
        encode_control(MessageType::BulkCredit, id, &credit, out_buf)?;
    }
    Ok(false)
}

/// Completes a vectored Tokio file write even when the kernel accepts only a prefix of the batch.
async fn write_bulk_payloads_vectored(
    file: &mut tokio::fs::File,
    records: &[BulkRecord],
) -> std::io::Result<()> {
    if records.len() == 1 {
        return file.write_all(&records[0].payload).await;
    }

    let mut record_index = 0usize;
    let mut record_offset = 0usize;

    while record_index < records.len() {
        let mut slices = Vec::with_capacity(records.len() - record_index);
        slices.push(IoSlice::new(
            &records[record_index].payload[record_offset..],
        ));
        slices.extend(
            records[record_index + 1..]
                .iter()
                .map(|record| IoSlice::new(&record.payload)),
        );

        let written = file.write_vectored(&slices).await?;
        if written == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "failed to write filesystem bulk batch",
            ));
        }

        let mut remaining = written;
        while record_index < records.len() {
            let record_remaining = records[record_index].payload.len() - record_offset;
            if remaining < record_remaining {
                record_offset += remaining;
                break;
            }
            remaining -= record_remaining;
            record_index += 1;
            record_offset = 0;
            if remaining == 0 {
                break;
            }
        }
    }
    Ok(())
}

/// Handles the exact end marker for a generation-8 filesystem write.
pub async fn handle_fs_bulk_finish(
    id: u32,
    finish: BulkFinish,
    session: &mut FsWriteSession,
    out_buf: &mut Vec<u8>,
) -> Result<bool, String> {
    let Some(receiver) = session.bulk.as_mut() else {
        return Err("bulk finish sent to a generation-6 filesystem write".into());
    };
    receiver
        .accept_finish(finish)
        .map_err(|error| format!("invalid filesystem bulk finish: {error}"))?;

    if let Some(expected) = session.expected_len
        && session.written != expected
    {
        encode_response(
            id,
            session.protocol_version,
            error_response(format!(
                "write length mismatch: expected {expected}, wrote {}",
                session.written
            )),
            out_buf,
        )?;
        return Ok(true);
    }

    let mut file = session.file.lock().await;
    if let Err(error) = file.flush().await {
        encode_response(
            id,
            session.protocol_version,
            error_response(FsFailure::io("flush", error)),
            out_buf,
        )?;
        return Ok(true);
    }
    encode_response(id, session.protocol_version, ok_response(None), out_buf)?;
    Ok(true)
}

//--------------------------------------------------------------------------------------------------
// Functions: Handlers
//--------------------------------------------------------------------------------------------------

async fn handle_realpath(path: &str) -> FsResponse {
    match realpath(path).await {
        Ok(path) => ok_response(Some(FsResponseData::Path(path))),
        Err(e) => error_response(FsFailure::io("realpath", e)),
    }
}

async fn handle_stat(path: &str, follow_symlink: bool) -> FsResponse {
    let result = if follow_symlink {
        tokio::fs::metadata(path).await
    } else {
        tokio::fs::symlink_metadata(path).await
    };

    match result {
        Ok(meta) => ok_response(Some(FsResponseData::Stat(metadata_to_entry_info(
            path, &meta,
        )))),
        Err(e) => error_response(FsFailure::io("stat", e)),
    }
}

async fn handle_setstat(path: &str, follow_symlink: bool, attrs: FsSetAttrs) -> FsResponse {
    match apply_path_attrs(path, follow_symlink, attrs).await {
        Ok(()) => ok_response(None),
        Err(e) => error_response(e.context("setstat")),
    }
}

async fn handle_list(path: &str) -> FsResponse {
    match read_all_dir(path).await {
        Ok(entries) => ok_response(Some(FsResponseData::List(entries))),
        Err(e) => error_response(e.context("readdir")),
    }
}

async fn handle_readlink(path: &str) -> FsResponse {
    match tokio::fs::read_link(path).await {
        Ok(target) => ok_response(Some(FsResponseData::Path(
            target.to_string_lossy().to_string(),
        ))),
        Err(e) => error_response(FsFailure::io("readlink", e)),
    }
}

async fn handle_symlink(target: &str, link_path: &str, user: Option<String>) -> FsResponse {
    let target = target.to_string();
    let link_path = link_path.to_string();
    match run_as_user(user, move || std::os::unix::fs::symlink(target, link_path)).await {
        Ok(Ok(())) => ok_response(None),
        Ok(Err(e)) => error_response(FsFailure::io("symlink", e)),
        Err(e) => error_response(e),
    }
}

async fn handle_open_file(
    id: u32,
    state: &mut FsState,
    path: &str,
    options: FsOpenOptions,
) -> FsResponse {
    let mut open_options = std::fs::OpenOptions::new();
    open_options
        .read(options.read)
        .write(options.write)
        .append(options.append)
        .create(options.create)
        .truncate(options.truncate)
        .create_new(options.create_new);
    if let Some(mode) = options.mode {
        open_options.mode(mode);
    }

    let open_path = path.to_string();
    match run_as_user(options.user, move || open_options.open(open_path)).await {
        Ok(Ok(file)) => match state.insert_file(
            id,
            tokio::fs::File::from_std(file),
            options.read,
            options.write,
            options.append,
            path.to_string(),
        ) {
            Ok(handle) => ok_response(Some(FsResponseData::Handle(handle))),
            Err(e) => error_response(format!("open: {e}")),
        },
        Ok(Err(e)) => error_response(FsFailure::io("open", e)),
        Err(e) => error_response(e),
    }
}

async fn handle_open_dir(id: u32, state: &mut FsState, path: &str) -> FsResponse {
    let open_path = path.to_string();
    match tokio::task::spawn_blocking(move || DirHandle::open(&open_path)).await {
        Ok(Ok(dir)) => match state.insert_dir(id, dir, path.to_string()) {
            Ok(handle) => ok_response(Some(FsResponseData::Handle(handle))),
            Err(e) => error_response(format!("opendir: {e}")),
        },
        Ok(Err(e)) => error_response(e),
        Err(e) => error_response(FsFailure::io("opendir", e)),
    }
}

async fn handle_close_handle(id: u32, state: &mut FsState, handle: u64) -> FsResponse {
    match state.close_handle(id, handle) {
        Ok(FsHandleEntry::File { file, .. }) => {
            let mut file = file.lock().await;
            match file.flush().await {
                Ok(()) => ok_response(None),
                Err(e) => error_response(FsFailure::io("close", e)),
            }
        }
        Ok(FsHandleEntry::Dir { .. }) => ok_response(None),
        Err(e) => error_response(format!("close: {e}")),
    }
}

async fn handle_read_dir(id: u32, state: &FsState, handle: u64, limit: Option<u32>) -> FsResponse {
    let (dir, path) = match state.dir(id, handle) {
        Ok(v) => v,
        Err(e) => return error_response(format!("readdir: {e}")),
    };

    let limit = limit.unwrap_or(DEFAULT_READ_DIR_LIMIT).max(1) as usize;
    let path_for_error = path.clone();
    match tokio::task::spawn_blocking(move || dir.entries(&path, limit)).await {
        Ok(Ok(entries)) => ok_response(Some(FsResponseData::List(entries))),
        Ok(Err(e)) => error_response(e.context(&format!("readdir {path_for_error}"))),
        Err(e) => error_response(FsFailure::io(&format!("readdir {path_for_error}"), e)),
    }
}

async fn handle_fstat(id: u32, state: &FsState, handle: u64) -> FsResponse {
    match state.handles.get(&handle) {
        Some(FsHandleEntry::File { file, path, .. }) => {
            if let Err(e) = state
                .handles
                .get(&handle)
                .expect("entry just matched")
                .ensure_owner(handle, id)
            {
                return error_response(format!("fstat: {e}"));
            }
            let file = file.lock().await;
            match file.metadata().await {
                Ok(meta) => ok_response(Some(FsResponseData::Stat(metadata_to_entry_info(
                    path, &meta,
                )))),
                Err(e) => error_response(FsFailure::io("fstat", e)),
            }
        }
        Some(FsHandleEntry::Dir { dir, path, .. }) => {
            if let Err(e) = state
                .handles
                .get(&handle)
                .expect("entry just matched")
                .ensure_owner(handle, id)
            {
                return error_response(format!("fstat: {e}"));
            }
            let dir = Arc::clone(dir);
            let path = path.clone();
            match tokio::task::spawn_blocking(move || dir.fd.metadata()).await {
                Ok(Ok(meta)) => ok_response(Some(FsResponseData::Stat(metadata_to_entry_info(
                    &path, &meta,
                )))),
                Ok(Err(e)) => error_response(FsFailure::io("fstat", e)),
                Err(e) => error_response(FsFailure::io("fstat", e)),
            }
        }
        None => error_response(format!("fstat: invalid handle: {handle}")),
    }
}

async fn handle_fsetstat(id: u32, state: &FsState, handle: u64, attrs: FsSetAttrs) -> FsResponse {
    let (file, _, _) = match state.file(id, handle, false, false) {
        Ok(v) => v,
        Err(e) => return error_response(format!("fsetstat: {e}")),
    };

    let mut file = file.lock().await;
    match apply_file_attrs(&mut file, attrs).await {
        Ok(()) => ok_response(None),
        Err(e) => error_response(e.context("fsetstat")),
    }
}

async fn handle_mkdir(path: &str, mode: Option<u32>, user: Option<String>) -> FsResponse {
    let path = path.to_string();
    match run_as_user(user, move || -> Result<(), FsFailure> {
        std::fs::create_dir_all(&path).map_err(|e| FsFailure::io("mkdir", e))?;
        if let Some(mode) = mode {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
                .map_err(|e| FsFailure::io("chmod", e))?;
        }
        Ok(())
    })
    .await
    {
        Ok(Ok(())) => ok_response(None),
        Ok(Err(e)) => error_response(e),
        Err(e) => error_response(e),
    }
}

/// Runs a blocking filesystem call with the filesystem identity of `user`.
///
/// The identity is thread-local (`setfsuid`/`setfsgid` and the raw `setgroups` syscall), so it never
/// leaks into other requests or exec sessions, and the kernel enforces the user's permissions and
/// assigns ownership of anything the call creates. `None` runs the call unchanged, as root.
async fn run_as_user<T, F>(user: Option<String>, f: F) -> Result<T, FsFailure>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let Some(user) = user else {
        return tokio::task::spawn_blocking(f)
            .await
            .map_err(|e| FsFailure::io("filesystem task", e));
    };
    let (uid, gid, groups) = crate::session::resolve_user_groups(&user)?;
    tokio::task::spawn_blocking(move || {
        let _identity = FsIdentity::switch(uid, gid, &groups)
            .map_err(|e| FsFailure::io(&format!("switch to {user}"), e))?;
        Ok(f())
    })
    .await
    .map_err(|e| FsFailure::io("filesystem task", e))?
}

/// Restores the thread's filesystem identity on drop, including when the call panics.
struct FsIdentity {
    uid: libc::c_int,
    gid: libc::c_int,
    groups: Vec<libc::gid_t>,
}

impl FsIdentity {
    fn switch(uid: u32, gid: u32, groups: &[libc::gid_t]) -> std::io::Result<Self> {
        let previous = current_groups()?;
        set_groups(groups)?;
        // Each call returns the previous id even when it fails, so a second call confirms the change.
        let identity = unsafe {
            Self {
                gid: libc::setfsgid(gid),
                uid: libc::setfsuid(uid),
                groups: previous,
            }
        };
        if unsafe { libc::setfsuid(uid) } != uid as libc::c_int
            || unsafe { libc::setfsgid(gid) } != gid as libc::c_int
        {
            return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        }
        Ok(identity)
    }
}

impl Drop for FsIdentity {
    fn drop(&mut self) {
        unsafe {
            libc::setfsuid(self.uid as libc::uid_t);
            libc::setfsgid(self.gid as libc::gid_t);
        }
        let _ = set_groups(&self.groups);
    }
}

fn current_groups() -> std::io::Result<Vec<libc::gid_t>> {
    let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    let mut groups = vec![0; count.max(0) as usize];
    let count = unsafe { libc::getgroups(groups.len() as libc::c_int, groups.as_mut_ptr()) };
    if count < 0 {
        return Err(std::io::Error::last_os_error());
    }
    groups.truncate(count as usize);
    Ok(groups)
}

/// Sets the calling thread's supplementary groups. `libc::setgroups` would change every thread in
/// the process, including concurrent root requests, so this calls the syscall directly.
fn set_groups(groups: &[libc::gid_t]) -> std::io::Result<()> {
    if unsafe { libc::syscall(libc::SYS_setgroups, groups.len(), groups.as_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

async fn handle_remove(path: &str) -> FsResponse {
    match tokio::fs::remove_file(path).await {
        Ok(()) => ok_response(None),
        Err(e) => error_response(FsFailure::io("remove", e)),
    }
}

async fn handle_remove_dir(path: &str) -> FsResponse {
    match tokio::fs::remove_dir(path).await {
        Ok(()) => ok_response(None),
        Err(e) => error_response(FsFailure::io("remove_dir", e)),
    }
}

async fn handle_copy(src: &str, dst: &str) -> FsResponse {
    match tokio::fs::copy(src, dst).await {
        Ok(_) => ok_response(None),
        Err(e) => error_response(FsFailure::io("copy", e)),
    }
}

async fn handle_rename(src: &str, dst: &str) -> FsResponse {
    match tokio::fs::rename(src, dst).await {
        Ok(()) => ok_response(None),
        Err(e) => error_response(FsFailure::io("rename", e)),
    }
}

async fn read_file_inline(path: &str, max_bytes: u64) -> (FsResponse, usize) {
    let limit = max_bytes.min(FS_INLINE_MAX_BYTES as u64);
    let path = path.to_string();

    let result = tokio::task::spawn_blocking(move || -> Result<FsResponseData, FsFailure> {
        let pre_meta = std::fs::metadata(&path).map_err(|e| FsFailure::io("open", e))?;
        if pre_meta.is_dir() {
            return Err(FsFailure::io(
                "read",
                std::io::Error::from_raw_os_error(libc::EISDIR),
            ));
        }
        if !pre_meta.is_file() {
            return Ok(FsResponseData::TooLarge { size: None });
        }
        if pre_meta.len() > limit {
            return Ok(FsResponseData::TooLarge {
                size: Some(pre_meta.len()),
            });
        }

        let mut open_options = std::fs::OpenOptions::new();
        // Avoid blocking on a concurrent swap to a FIFO or device between stat and open.
        open_options.read(true).custom_flags(libc::O_NONBLOCK);
        let file = match open_options.open(&path) {
            Ok(file) => file,
            // O_NONBLOCK returns EWOULDBLOCK on a regular file held under a Linux write lease;
            // fall back to the streaming path which waits for lease break.
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                return Ok(FsResponseData::TooLarge { size: None });
            }
            Err(e) => return Err(FsFailure::io("open", e)),
        };

        let meta = file.metadata().map_err(|e| FsFailure::io("stat", e))?;
        if meta.is_dir() {
            return Err(FsFailure::io(
                "read",
                std::io::Error::from_raw_os_error(libc::EISDIR),
            ));
        }
        if !meta.is_file() {
            return Ok(FsResponseData::TooLarge { size: None });
        }
        let reported_len = meta.len();
        if reported_len > limit {
            return Ok(FsResponseData::TooLarge {
                size: Some(reported_len),
            });
        }

        let capacity = (reported_len as usize).min(limit as usize);
        let mut buf = Vec::with_capacity(capacity);
        file.take(limit.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| FsFailure::io("read", e))?;
        if buf.len() as u64 > limit {
            return Ok(FsResponseData::TooLarge { size: None });
        }

        Ok(FsResponseData::Data(buf))
    })
    .await;

    match result {
        Ok(Ok(FsResponseData::Data(data))) => {
            let len = data.len();
            (ok_response(Some(FsResponseData::Data(data))), len)
        }
        Ok(Ok(data)) => (ok_response(Some(data)), 0),
        Ok(Err(e)) => (error_response(e), 0),
        Err(e) => (error_response(FsFailure::io("read_file task", e)), 0),
    }
}

async fn write_file_inline(
    path: &str,
    data: Vec<u8>,
    write_guard: Option<InlineWriteGuard>,
    input_charge: Option<InputCharge>,
) -> (FsResponse, usize) {
    if data.len() > FS_INLINE_MAX_BYTES {
        return (
            error_response(format!(
                "write_file: payload of {} bytes exceeds inline limit of {FS_INLINE_MAX_BYTES} bytes",
                data.len()
            )),
            0,
        );
    }

    let len = data.len();
    let path = path.to_string();
    let result = tokio::task::spawn_blocking(move || -> Result<(), FsFailure> {
        let _input_charge = input_charge;
        let _write_guard = write_guard;
        if let Ok(meta) = std::fs::metadata(&path)
            && meta.file_type().is_fifo()
        {
            return Err(FsFailure::io(
                "seek",
                std::io::Error::from_raw_os_error(libc::ESPIPE),
            ));
        }

        let mut file = open_write_target(&path)?;
        // Match the streaming write path: reject non-seekable descriptors (pipes/FIFOs)
        // before writing so a stalled reader cannot block the guest agent loop.
        file.seek(SeekFrom::Start(0))
            .map_err(|e| FsFailure::io("seek", e))?;
        file.write_all(&data)
            .map_err(|e| FsFailure::io("write", e))?;
        file.flush().map_err(|e| FsFailure::io("flush", e))?;
        Ok(())
    })
    .await;

    match result {
        Ok(Ok(())) => (ok_response(None), len),
        Ok(Err(e)) => (error_response(e), 0),
        Err(e) => (error_response(FsFailure::io("write_file task", e)), 0),
    }
}

fn open_write_target(path: &str) -> Result<std::fs::File, FsFailure> {
    let mut open_options = std::fs::OpenOptions::new();
    // Avoid blocking if a regular file is swapped for a readerless FIFO after the pre-check.
    open_options
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(libc::O_NONBLOCK);

    match open_options.open(path) {
        Ok(file) => Ok(file),
        Err(e)
            if e.raw_os_error() == Some(libc::ENXIO)
                && std::fs::metadata(path).is_ok_and(|m| m.file_type().is_fifo()) =>
        {
            Err(FsFailure::io(
                "seek",
                std::io::Error::from_raw_os_error(libc::ESPIPE),
            ))
        }
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
            // A regular file under a Linux lease can return EWOULDBLOCK on O_NONBLOCK open;
            // confirm it is still a regular file before retrying with a blocking open.
            let Ok(meta) = std::fs::metadata(path) else {
                return Err(FsFailure::io("open", e));
            };
            if meta.file_type().is_fifo() {
                return Err(FsFailure::io(
                    "seek",
                    std::io::Error::from_raw_os_error(libc::ESPIPE),
                ));
            }
            if !meta.is_file() {
                return Err(FsFailure::io("open", e));
            }

            let mut blocking = std::fs::OpenOptions::new();
            blocking.write(true).create(true).truncate(true);
            blocking
                .open(path)
                .map_err(|err| FsFailure::io("open", err))
        }
        Err(e) => Err(FsFailure::io("open", e)),
    }
}

fn accept_fs_read_offer(offer: BulkOffer) -> Result<BulkAccepted, String> {
    let offer = offer
        .validate()
        .map_err(|error| format!("invalid filesystem read bulk offer: {error}"))?;
    if offer.guest_to_host_credit_limit == 0 {
        return Err("filesystem read bulk offer must grant guest-to-host credit".into());
    }
    Ok(BulkAccepted {
        kind: BulkKind::Filesystem,
        flows: BULK_FLOW_MASK_GUEST_TO_HOST,
        format: offer.format,
        max_record_payload: offer
            .max_record_payload
            .min(DEFAULT_FILESYSTEM_BULK_RECORD_PAYLOAD),
        host_to_guest_credit_limit: 0,
        guest_to_host_credit_limit: offer.guest_to_host_credit_limit,
    })
}

fn accept_fs_write_offer(offer: BulkOffer) -> Result<BulkAccepted, String> {
    let offer = offer
        .validate()
        .map_err(|error| format!("invalid filesystem write bulk offer: {error}"))?;
    if offer.guest_to_host_credit_limit != 0 {
        return Err("filesystem write bulk offer must not grant guest-to-host credit".into());
    }
    Ok(BulkAccepted {
        kind: BulkKind::Filesystem,
        flows: BULK_FLOW_MASK_HOST_TO_GUEST,
        format: offer.format,
        max_record_payload: offer
            .max_record_payload
            .min(DEFAULT_FILESYSTEM_BULK_RECORD_PAYLOAD),
        host_to_guest_credit_limit: DEFAULT_FILESYSTEM_BULK_WINDOW,
        guest_to_host_credit_limit: 0,
    })
}

#[allow(clippy::too_many_arguments)]
async fn handle_bulk_read_stream(
    id: u32,
    protocol_version: u8,
    file: Arc<Mutex<tokio::fs::File>>,
    offset: u64,
    len: Option<u64>,
    mut sender: BulkSendState,
    mut credit_rx: watch::Receiver<Option<BulkCredit>>,
    tx: &SessionOutputSender,
) {
    let mut file = file.lock().await;
    if let Err(error) = file.seek(std::io::SeekFrom::Start(offset)).await {
        send_raw_response(
            id,
            protocol_version,
            error_response(FsFailure::io("seek", error)),
            tx,
        )
        .await;
        return;
    }

    let mut remaining = len;
    loop {
        if remaining == Some(0) {
            break;
        }
        while sender.available_credit() == 0 {
            if credit_rx.changed().await.is_err() {
                return;
            }
            let Some(credit) = *credit_rx.borrow_and_update() else {
                continue;
            };
            if let Err(error) = sender.apply_credit(credit) {
                send_raw_response(
                    id,
                    protocol_version,
                    error_response(format!("invalid filesystem bulk credit: {error}")),
                    tx,
                )
                .await;
                return;
            }
        }

        let read_len = sender
            .available_credit()
            .min(sender.max_record_payload() as u64)
            .min(remaining.unwrap_or(u64::MAX)) as usize;
        let Some(permit) = tx.reserve_bulk(read_len).await else {
            return;
        };
        let mut payload = vec![0u8; read_len];
        match file.read(&mut payload).await {
            Ok(0) => break,
            Ok(read) => {
                payload.truncate(read);
                if let Some(remaining) = &mut remaining {
                    *remaining = remaining.saturating_sub(read as u64);
                }
                let record_offset = match sender.admit(read) {
                    Ok(offset) => offset,
                    Err(error) => {
                        send_raw_response(
                            id,
                            protocol_version,
                            error_response(format!("admit filesystem bulk record: {error}")),
                            tx,
                        )
                        .await;
                        return;
                    }
                };
                let record = BulkRecord {
                    id,
                    kind: BulkKind::Filesystem,
                    flow: BulkFlow::GuestToHost,
                    offset: record_offset,
                    payload: Bytes::from(payload),
                };
                let output = BulkSessionOutput::new(record, RawActivity::fs_bytes(read));
                if !tx
                    .send_reserved(id, SessionOutput::Bulk(output), permit)
                    .await
                {
                    return;
                }
            }
            Err(error) => {
                send_raw_response(
                    id,
                    protocol_version,
                    error_response(FsFailure::io("read", error)),
                    tx,
                )
                .await;
                return;
            }
        }
    }

    let finish = match sender.finish() {
        Ok(finish) => finish,
        Err(error) => {
            send_raw_response(
                id,
                protocol_version,
                error_response(format!("finish filesystem bulk read: {error}")),
                tx,
            )
            .await;
            return;
        }
    };
    if !send_raw_control(id, MessageType::BulkFinish, &finish, None, tx).await {
        return;
    }
    send_raw_response(id, protocol_version, ok_response(None), tx).await;
}

async fn handle_read_stream(
    id: u32,
    protocol_version: u8,
    file: Arc<Mutex<tokio::fs::File>>,
    offset: u64,
    len: Option<u64>,
    tx: &SessionOutputSender,
) {
    let mut file = file.lock().await;
    if let Err(e) = file.seek(std::io::SeekFrom::Start(offset)).await {
        send_raw_response(
            id,
            protocol_version,
            error_response(FsFailure::io("seek", e)),
            tx,
        )
        .await;
        return;
    }

    let mut remaining = len;
    let mut chunk = vec![0u8; FS_CHUNK_SIZE];
    let mut buf = Vec::new();

    loop {
        // Reserve before the file read and CBOR materialization so concurrent streams cannot
        // each create an uncharged maximum-sized frame while aggregate output is saturated.
        let Some(permit) = tx.reserve(codec::MAX_FRAME_SIZE as usize + 4).await else {
            return;
        };
        let read_len = match remaining {
            Some(0) => break,
            Some(n) => chunk.len().min(n as usize),
            None => chunk.len(),
        };

        match file.read(&mut chunk[..read_len]).await {
            Ok(0) => break,
            Ok(n) => {
                if let Some(ref mut remaining) = remaining {
                    *remaining = remaining.saturating_sub(n as u64);
                }
                let data = FsData {
                    data: chunk[..n].to_vec(),
                };
                let msg = match Message::with_payload(MessageType::FsData, id, &data) {
                    Ok(msg) => msg,
                    Err(e) => {
                        send_raw_response(
                            id,
                            protocol_version,
                            error_response(format!("encode chunk: {e}")),
                            tx,
                        )
                        .await;
                        return;
                    }
                };
                buf.clear();
                if let Err(e) = codec::encode_to_buf(&msg, &mut buf) {
                    send_raw_response(
                        id,
                        protocol_version,
                        error_response(format!("encode chunk frame: {e}")),
                        tx,
                    )
                    .await;
                    return;
                }
                let output =
                    RawSessionOutput::new(std::mem::take(&mut buf), RawActivity::fs_bytes(n), None);
                if !tx
                    .send_reserved(id, SessionOutput::Raw(output), permit)
                    .await
                {
                    return;
                }
            }
            Err(e) => {
                send_raw_response(
                    id,
                    protocol_version,
                    error_response(FsFailure::io("read", e)),
                    tx,
                )
                .await;
                return;
            }
        }
    }

    send_raw_response(id, protocol_version, ok_response(None), tx).await;
}

//--------------------------------------------------------------------------------------------------
// Functions: Attribute Helpers
//--------------------------------------------------------------------------------------------------

async fn apply_path_attrs(
    path: &str,
    follow_symlink: bool,
    attrs: FsSetAttrs,
) -> Result<(), FsFailure> {
    if let Some(size) = attrs.size {
        let mut options = tokio::fs::OpenOptions::new();
        options.write(true);
        if !follow_symlink {
            // A symlink has no length of its own, so refuse instead of resizing
            // its target. `O_NOFOLLOW` also prevents the path from changing
            // into a symlink between a check and the open.
            options.custom_flags(libc::O_NOFOLLOW);
        }
        let file = options.open(path).await.map_err(|e| {
            if !follow_symlink && e.raw_os_error() == Some(libc::ELOOP) {
                FsFailure {
                    message: "resize on symlink without following is not supported".to_owned(),
                    ..FsFailure::from(e)
                }
            } else {
                FsFailure::io("open for truncate", e)
            }
        })?;
        file.set_len(size)
            .await
            .map_err(|e| FsFailure::io("set_len", e))?;
    }

    if let Some(mode) = attrs.mode {
        if !follow_symlink
            && tokio::fs::symlink_metadata(path)
                .await
                .map_err(|e| FsFailure::io("lstat before chmod", e))?
                .file_type()
                .is_symlink()
        {
            return Err(FsFailure::from(
                "chmod on symlink without following is not supported".to_owned(),
            ));
        }
        tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .await
            .map_err(|e| FsFailure::io("chmod", e))?;
    }

    if attrs.uid.is_some() || attrs.gid.is_some() {
        chown_path(path, follow_symlink, attrs.uid, attrs.gid)?;
    }

    if attrs.atime.is_some() || attrs.mtime.is_some() {
        set_times_path(path, follow_symlink, attrs.atime, attrs.mtime)?;
    }

    Ok(())
}

async fn apply_file_attrs(file: &mut tokio::fs::File, attrs: FsSetAttrs) -> Result<(), FsFailure> {
    if let Some(size) = attrs.size {
        file.set_len(size)
            .await
            .map_err(|e| FsFailure::io("set_len", e))?;
    }

    if let Some(mode) = attrs.mode {
        file.set_permissions(std::fs::Permissions::from_mode(mode))
            .await
            .map_err(|e| FsFailure::io("chmod", e))?;
    }

    if attrs.uid.is_some() || attrs.gid.is_some() {
        let uid = attrs.uid.map(|v| v as libc::uid_t).unwrap_or(!0);
        let gid = attrs.gid.map(|v| v as libc::gid_t).unwrap_or(!0);
        let rc = unsafe { libc::fchown(file.as_raw_fd(), uid, gid) };
        if rc != 0 {
            return Err(FsFailure::io("fchown", std::io::Error::last_os_error()));
        }
    }

    if attrs.atime.is_some() || attrs.mtime.is_some() {
        set_times_fd(file.as_raw_fd(), attrs.atime, attrs.mtime)?;
    }

    Ok(())
}

fn chown_path(
    path: &str,
    follow_symlink: bool,
    uid: Option<u32>,
    gid: Option<u32>,
) -> Result<(), FsFailure> {
    let c_path = cstring_path(path)?;
    let uid = uid.map(|v| v as libc::uid_t).unwrap_or(!0);
    let gid = gid.map(|v| v as libc::gid_t).unwrap_or(!0);
    let rc = unsafe {
        if follow_symlink {
            libc::chown(c_path.as_ptr(), uid, gid)
        } else {
            libc::lchown(c_path.as_ptr(), uid, gid)
        }
    };
    if rc != 0 {
        return Err(FsFailure::io("chown", std::io::Error::last_os_error()));
    }
    Ok(())
}

fn set_times_path(
    path: &str,
    follow_symlink: bool,
    atime: Option<i64>,
    mtime: Option<i64>,
) -> Result<(), FsFailure> {
    let times = timespecs(atime, mtime);
    let c_path = cstring_path(path)?;
    let flags = if follow_symlink {
        0
    } else {
        libc::AT_SYMLINK_NOFOLLOW
    };
    let rc = unsafe { libc::utimensat(libc::AT_FDCWD, c_path.as_ptr(), times.as_ptr(), flags) };
    if rc != 0 {
        return Err(FsFailure::io("utimensat", std::io::Error::last_os_error()));
    }
    Ok(())
}

/// Apply the requested times through the open descriptor.
///
/// Omitted values use `UTIME_OMIT`, so the kernel preserves them. The original
/// path is never consulted: a renamed or unlinked file still updates, and a
/// replacement at that path cannot supply times for this file.
fn set_times_fd(
    fd: std::os::fd::RawFd,
    atime: Option<i64>,
    mtime: Option<i64>,
) -> Result<(), FsFailure> {
    let times = timespecs(atime, mtime);
    let rc = unsafe { libc::futimens(fd, times.as_ptr()) };
    if rc != 0 {
        return Err(FsFailure::io("futimens", std::io::Error::last_os_error()));
    }
    Ok(())
}

/// Build the `utimensat`/`futimens` pair, marking omitted values with
/// `UTIME_OMIT` so the kernel leaves the corresponding time unchanged.
fn timespecs(atime: Option<i64>, mtime: Option<i64>) -> [libc::timespec; 2] {
    [optional_timespec(atime), optional_timespec(mtime)]
}

fn optional_timespec(seconds: Option<i64>) -> libc::timespec {
    match seconds {
        Some(seconds) => libc::timespec {
            tv_sec: seconds as _,
            tv_nsec: 0,
        },
        None => libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
    }
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

/// Builds the reply to a client at `protocol_version`.
///
/// Every response in this module is built here, so the typed error fields never reach a client
/// older than [`FS_ERROR_CODES_PROTOCOL_VERSION`].
fn response_message(
    id: u32,
    protocol_version: u8,
    mut resp: FsResponse,
) -> ProtocolResult<Message> {
    if protocol_version < FS_ERROR_CODES_PROTOCOL_VERSION {
        resp.error_kind = None;
        resp.errno = None;
        resp.errno_name = None;
    }
    Message::with_payload(MessageType::FsResponse, id, &resp)
}

fn encode_response(
    id: u32,
    protocol_version: u8,
    resp: FsResponse,
    out_buf: &mut Vec<u8>,
) -> Result<(), String> {
    let msg = response_message(id, protocol_version, resp)
        .map_err(|e| format!("encode fs response: {e}"))?;
    codec::encode_to_buf(&msg, out_buf).map_err(|e| format!("encode fs response frame: {e}"))?;
    Ok(())
}

fn encode_control<T: Serialize>(
    message_type: MessageType,
    id: u32,
    payload: &T,
    out_buf: &mut Vec<u8>,
) -> Result<(), String> {
    let message = Message::with_payload(message_type, id, payload)
        .map_err(|error| format!("encode {}: {error}", message_type.as_str()))?;
    codec::encode_to_buf(&message, out_buf)
        .map_err(|error| format!("encode {} frame: {error}", message_type.as_str()))
}

async fn send_raw_control<T: Serialize>(
    id: u32,
    message_type: MessageType,
    payload: &T,
    completion: Option<RawSessionCompletion>,
    tx: &SessionOutputSender,
) -> bool {
    let mut frame = Vec::new();
    if let Err(error) = encode_control(message_type, id, payload, &mut frame) {
        eprintln!("failed to {error}");
        return false;
    }
    tx.send(
        id,
        SessionOutput::Raw(RawSessionOutput::new(
            frame,
            RawActivity::guest_message(),
            completion,
        )),
    )
    .await
}

async fn send_inline_fs_response(
    id: u32,
    protocol_version: u8,
    resp: FsResponse,
    fs_bytes: usize,
    tx: &SessionOutputSender,
    permit: SessionOutputPermit,
    reserved_bytes: usize,
) {
    let initial_cap = if matches!(resp.data, Some(FsResponseData::Data(_))) {
        fs_bytes.saturating_add(512)
    } else {
        512
    };
    let msg = match response_message(id, protocol_version, resp) {
        Ok(msg) => msg,
        Err(e) => {
            eprintln!("failed to encode fs response for {id}: {e}");
            return;
        }
    };
    let mut buf = Vec::with_capacity(initial_cap);
    if let Err(e) = codec::encode_to_buf(&msg, &mut buf) {
        eprintln!("failed to encode fs response frame for {id}: {e}");
        return;
    }

    let activity = if fs_bytes > 0 {
        RawActivity::fs_bytes(fs_bytes)
    } else {
        RawActivity::guest_message()
    };
    let output = RawSessionOutput::new(buf, activity, Some(RawSessionCompletion::FsRead));
    if fs_bytes == 0 || output.frame.capacity() <= reserved_bytes {
        let _ = tx
            .send_reserved(id, SessionOutput::Raw(output), permit)
            .await;
    } else {
        drop(permit);
        let _ = tx.send(id, SessionOutput::Raw(output)).await;
    }
}

async fn send_raw_response(
    id: u32,
    protocol_version: u8,
    resp: FsResponse,
    tx: &SessionOutputSender,
) {
    match response_message(id, protocol_version, resp) {
        Ok(msg) => {
            let mut buf = Vec::new();
            match codec::encode_to_buf(&msg, &mut buf) {
                Ok(()) => {
                    let output = RawSessionOutput::new(
                        buf,
                        RawActivity::guest_message(),
                        Some(RawSessionCompletion::FsRead),
                    );
                    let _ = tx.send(id, SessionOutput::Raw(output)).await;
                }
                Err(e) => {
                    eprintln!("failed to encode fs response frame for {id}: {e}");
                }
            }
        }
        Err(e) => {
            eprintln!("failed to encode fs response for {id}: {e}");
        }
    }
}

async fn realpath(path: &str) -> std::io::Result<String> {
    match tokio::fs::canonicalize(path).await {
        Ok(path) => Ok(path.to_string_lossy().to_string()),
        Err(original_error) => {
            let path = Path::new(path);
            let Some(parent) = path.parent() else {
                return Err(original_error);
            };
            let Ok(parent) = tokio::fs::canonicalize(parent).await else {
                return Err(original_error);
            };
            let resolved = match path.file_name() {
                Some(name) => parent.join(name),
                None => parent,
            };
            Ok(resolved.to_string_lossy().to_string())
        }
    }
}

async fn read_all_dir(path: &str) -> Result<Vec<FsEntryInfo>, FsFailure> {
    let mut dir = tokio::fs::read_dir(path)
        .await
        .map_err(|e| FsFailure::io("opendir", e))?;
    let mut entries = Vec::new();

    loop {
        match dir.next_entry().await {
            Ok(Some(entry)) => {
                let entry_path = entry.path();
                let path_str = entry_path.to_string_lossy().to_string();
                match tokio::fs::symlink_metadata(&entry_path).await {
                    Ok(meta) => entries.push(metadata_to_entry_info(&path_str, &meta)),
                    Err(_) => entries.push(unknown_entry_info(&path_str)),
                }
            }
            Ok(None) => break,
            Err(e) => return Err(e.into()),
        }
    }

    Ok(entries)
}

fn ok_response(data: Option<FsResponseData>) -> FsResponse {
    FsResponse {
        ok: true,
        error: None,
        data,
        error_kind: None,
        errno: None,
        errno_name: None,
    }
}

fn error_response(failure: impl Into<FsFailure>) -> FsResponse {
    let FsFailure {
        message,
        kind,
        errno,
    } = failure.into();

    FsResponse {
        ok: false,
        error: Some(message),
        data: None,
        error_kind: kind,
        errno,
        errno_name: errno.and_then(errno_name).map(str::to_string),
    }
}

/// Classifies an OS failure by `errno`, falling back to `ErrorKind` for errors without one.
///
/// Matching `errno` first keeps the wire classification independent of the standard library's
/// `errno` to `ErrorKind` table.
fn classify_io_error(error: &std::io::Error) -> FsErrorKind {
    if let Some(errno) = error.raw_os_error() {
        return match errno {
            libc::ENOENT => FsErrorKind::NotFound,
            libc::EACCES | libc::EPERM => FsErrorKind::PermissionDenied,
            libc::EEXIST => FsErrorKind::AlreadyExists,
            libc::ENOTEMPTY => FsErrorKind::NotEmpty,
            libc::EISDIR => FsErrorKind::IsDirectory,
            libc::ENOTDIR => FsErrorKind::NotDirectory,
            libc::ENOSPC => FsErrorKind::NoSpace,
            libc::EFBIG => FsErrorKind::TooLarge,
            libc::EINVAL => FsErrorKind::InvalidInput,
            _ => FsErrorKind::Io,
        };
    }

    match error.kind() {
        std::io::ErrorKind::NotFound => FsErrorKind::NotFound,
        std::io::ErrorKind::PermissionDenied => FsErrorKind::PermissionDenied,
        std::io::ErrorKind::AlreadyExists => FsErrorKind::AlreadyExists,
        std::io::ErrorKind::DirectoryNotEmpty => FsErrorKind::NotEmpty,
        std::io::ErrorKind::IsADirectory => FsErrorKind::IsDirectory,
        std::io::ErrorKind::NotADirectory => FsErrorKind::NotDirectory,
        std::io::ErrorKind::StorageFull => FsErrorKind::NoSpace,
        std::io::ErrorKind::FileTooLarge => FsErrorKind::TooLarge,
        std::io::ErrorKind::InvalidInput => FsErrorKind::InvalidInput,
        _ => FsErrorKind::Io,
    }
}

fn metadata_to_entry_info(path: &str, meta: &std::fs::Metadata) -> FsEntryInfo {
    let kind = if meta.is_file() {
        "file"
    } else if meta.is_dir() {
        "dir"
    } else if meta.is_symlink() {
        "symlink"
    } else {
        "other"
    };

    let mtime = Some(meta.mtime());
    let atime = Some(meta.atime());

    FsEntryInfo {
        path: path.to_string(),
        kind: kind.to_string(),
        size: meta.len(),
        mode: meta.mode(),
        modified: mtime,
        uid: meta.uid(),
        gid: meta.gid(),
        atime,
        mtime,
    }
}

/// Reads the next entry's name and `d_type`, skipping `.` and `..`.
fn next_dir_name(stream: &mut DirStream) -> std::io::Result<Option<(Vec<u8>, u8)>> {
    loop {
        unsafe {
            *libc::__errno_location() = 0;
        }
        let entry = unsafe { libc::readdir(stream.ptr) };
        if entry.is_null() {
            let error = std::io::Error::last_os_error();
            return if error.raw_os_error() == Some(0) {
                Ok(None)
            } else {
                Err(error)
            };
        }
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }
            .to_bytes()
            .to_vec();
        if name == b"." || name == b".." {
            continue;
        }
        let d_type = unsafe { (*entry).d_type };
        return Ok(Some((name, d_type)));
    }
}

fn stat_to_entry_info(path: &str, stat: &libc::stat) -> FsEntryInfo {
    let kind = match stat.st_mode & libc::S_IFMT {
        libc::S_IFREG => "file",
        libc::S_IFDIR => "dir",
        libc::S_IFLNK => "symlink",
        _ => "other",
    };
    let mtime = Some(stat.st_mtime);
    let atime = Some(stat.st_atime);
    FsEntryInfo {
        path: path.to_string(),
        kind: kind.to_string(),
        size: stat.st_size.max(0) as u64,
        mode: stat.st_mode,
        modified: mtime,
        uid: stat.st_uid,
        gid: stat.st_gid,
        atime,
        mtime,
    }
}

fn unknown_entry_info(path: &str) -> FsEntryInfo {
    FsEntryInfo {
        path: path.to_string(),
        kind: "other".to_string(),
        size: 0,
        mode: 0,
        modified: None,
        uid: 0,
        gid: 0,
        atime: None,
        mtime: None,
    }
}

fn cstring_path(path: impl AsRef<Path>) -> Result<CString, FsFailure> {
    CString::new(path.as_ref().as_os_str().as_bytes())
        .map_err(|e| FsFailure::io("path contains NUL", e))
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use microsandbox_protocol::message::PROTOCOL_VERSION;

    use crate::test_support::{ExhaustedDescriptors, run_isolated};

    use super::*;

    #[test]
    fn filesystem_offer_preserves_an_older_hosts_smaller_record_limit() {
        assert_eq!(
            DEFAULT_FILESYSTEM_BULK_RECORD_PAYLOAD as usize,
            FS_CHUNK_SIZE
        );
        let old_offer = BulkOffer {
            max_record_payload: microsandbox_protocol::bulk::DEFAULT_BULK_RECORD_PAYLOAD,
            ..BulkOffer::filesystem_write()
        };

        let accepted = accept_fs_write_offer(old_offer).unwrap();
        assert_eq!(
            accepted.max_record_payload,
            microsandbox_protocol::bulk::DEFAULT_BULK_RECORD_PAYLOAD
        );
        assert_eq!(
            accepted.host_to_guest_credit_limit,
            DEFAULT_FILESYSTEM_BULK_WINDOW
        );
    }

    #[tokio::test]
    async fn raw_bulk_write_requires_exact_offsets_and_finish_length() {
        let path = test_path("bulk-write");
        let file = tokio::fs::File::create(&path).await.unwrap();
        let mut session = FsWriteSession {
            owner_id: 1,
            protocol_version: PROTOCOL_VERSION,
            handle: 1,
            file: Arc::new(Mutex::new(file)),
            offset: 0,
            append: false,
            expected_len: Some(7),
            written: 0,
            bulk: Some(
                BulkReceiveState::new(
                    BulkKind::Filesystem,
                    BulkFlow::HostToGuest,
                    microsandbox_protocol::bulk::DEFAULT_BULK_RECORD_PAYLOAD,
                    DEFAULT_FILESYSTEM_BULK_WINDOW,
                    DEFAULT_FILESYSTEM_BULK_WINDOW,
                )
                .unwrap(),
            ),
        };
        let mut out = Vec::new();

        let wrong_offset = BulkRecord {
            id: 1,
            kind: BulkKind::Filesystem,
            flow: BulkFlow::HostToGuest,
            offset: 1,
            payload: Bytes::from_static(b"ignored"),
        };
        assert!(
            handle_fs_bulk_record(1, &wrong_offset, &mut session, &mut out)
                .await
                .unwrap_err()
                .contains("does not match expected")
        );

        let first = BulkRecord {
            offset: 0,
            payload: Bytes::from_static(b"ign"),
            ..wrong_offset
        };
        let second = BulkRecord {
            offset: 3,
            payload: Bytes::from_static(b"ored"),
            ..first.clone()
        };
        assert!(
            !handle_fs_bulk_records(1, &[first, second], &mut session, &mut out)
                .await
                .unwrap()
        );
        assert!(
            handle_fs_bulk_finish(
                1,
                BulkFinish {
                    kind: BulkKind::Filesystem,
                    flow: BulkFlow::HostToGuest,
                    final_offset: 7,
                },
                &mut session,
                &mut out,
            )
            .await
            .unwrap()
        );
        drop(session);

        let response = codec::try_decode_from_buf(&mut out).unwrap().unwrap();
        assert_eq!(response.t, MessageType::FsResponse);
        assert!(response.payload::<FsResponse>().unwrap().ok);
        assert_eq!(tokio::fs::read(&path).await.unwrap(), b"ignored");
        tokio::fs::remove_file(path).await.unwrap();
    }

    #[tokio::test]
    async fn raw_bulk_read_emits_payload_exact_finish_then_terminal_response() {
        let path = test_path("bulk-read");
        tokio::fs::write(&path, b"raw-read-payload").await.unwrap();
        let file = tokio::fs::File::open(&path).await.unwrap();
        let sender = BulkSendState::new(
            BulkKind::Filesystem,
            BulkFlow::GuestToHost,
            microsandbox_protocol::bulk::DEFAULT_BULK_RECORD_PAYLOAD,
            DEFAULT_FILESYSTEM_BULK_WINDOW,
        )
        .unwrap();
        let (_credit_tx, credit_rx) = watch::channel(None);
        let (session_tx, mut session_rx) = SessionOutputSender::channel();

        handle_bulk_read_stream(
            2,
            PROTOCOL_VERSION,
            Arc::new(Mutex::new(file)),
            0,
            None,
            sender,
            credit_rx,
            &session_tx,
        )
        .await;

        let first = session_rx.recv().await.unwrap();
        let SessionOutput::Bulk(first) = first.output else {
            panic!("expected raw filesystem record");
        };
        assert_eq!(first.record.offset, 0);
        assert_eq!(
            first.record.payload,
            Bytes::from_static(b"raw-read-payload")
        );

        let finish = decode_raw_output(session_rx.recv().await.unwrap().output);
        assert_eq!(finish.t, MessageType::BulkFinish);
        let finish: BulkFinish = finish.payload().unwrap();
        assert_eq!(finish.final_offset, b"raw-read-payload".len() as u64);
        let response = decode_raw_output(session_rx.recv().await.unwrap().output);
        assert_eq!(response.t, MessageType::FsResponse);
        assert!(response.payload::<FsResponse>().unwrap().ok);
        tokio::fs::remove_file(path).await.unwrap();
    }

    #[tokio::test]
    async fn requested_user_owns_created_entries_and_is_bound_by_permissions() {
        // Switching the filesystem identity needs root.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let user = Some("nobody".to_string());
        let nobody = crate::session::resolve_default_user(user.as_deref()).unwrap();
        let owner = |path: &std::path::Path| {
            let meta = std::fs::symlink_metadata(path).unwrap();
            (meta.uid(), meta.gid())
        };
        let dir = test_path("as-user");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let mut state = FsState::default();
        let open = |user: Option<String>| FsOpenOptions {
            write: true,
            create: true,
            user,
            ..Default::default()
        };

        let file = dir.join("file");
        let resp =
            handle_open_file(1, &mut state, file.to_str().unwrap(), open(user.clone())).await;
        assert!(resp.ok, "{:?}", resp.error);
        assert_eq!(owner(&file), nobody);

        let nested = dir.join("a/b");
        let resp = handle_mkdir(nested.to_str().unwrap(), Some(0o755), user.clone()).await;
        assert!(resp.ok, "{:?}", resp.error);
        assert_eq!(owner(&dir.join("a")), nobody);
        assert_eq!(owner(&nested), nobody);

        let link = dir.join("link");
        let resp = handle_symlink("file", link.to_str().unwrap(), user.clone()).await;
        assert!(resp.ok, "{:?}", resp.error);
        assert_eq!(owner(&link), nobody);

        // Entries created without a user stay root-owned, and the user cannot open them.
        let root_file = dir.join("root-file");
        let resp = handle_open_file(2, &mut state, root_file.to_str().unwrap(), open(None)).await;
        assert!(resp.ok, "{:?}", resp.error);
        std::fs::set_permissions(&root_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(owner(&root_file), (0, 0));
        let resp = handle_open_file(
            3,
            &mut state,
            root_file.to_str().unwrap(),
            open(user.clone()),
        )
        .await;
        assert!(!resp.ok);

        // The identity is confined to the request.
        let after = dir.join("after");
        let resp = handle_open_file(4, &mut state, after.to_str().unwrap(), open(None)).await;
        assert!(resp.ok, "{:?}", resp.error);
        assert_eq!(owner(&after), (0, 0));

        // The rest edits /etc/group, so it runs only where the caller opted in (a throwaway container).
        if std::env::var_os("MSB_TEST_EDIT_ETC_GROUP").is_none() {
            std::fs::remove_dir_all(dir).unwrap();
            return;
        }
        // A directory writable only through a supplementary group of the user.
        struct RestoreGroupFile(Vec<u8>);
        impl Drop for RestoreGroupFile {
            fn drop(&mut self) {
                std::fs::write("/etc/group", &self.0).unwrap();
            }
        }
        let group_gid = 54321;
        let original = std::fs::read("/etc/group").unwrap();
        let _restore = RestoreGroupFile(original.clone());
        let mut entries = original;
        entries.extend_from_slice(format!("msb-shared:x:{group_gid}:nobody\n").as_bytes());
        std::fs::write("/etc/group", entries).unwrap();
        let shared = dir.join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::os::unix::fs::chown(&shared, None, Some(group_gid)).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o770)).unwrap();
        let root_groups = current_groups().unwrap();
        let in_shared = shared.join("file");
        let resp = handle_open_file(
            5,
            &mut state,
            in_shared.to_str().unwrap(),
            open(user.clone()),
        )
        .await;
        assert!(resp.ok, "{:?}", resp.error);
        assert_eq!(owner(&in_shared), nobody);
        let resp = handle_mkdir(shared.join("sub").to_str().unwrap(), None, user.clone()).await;
        assert!(resp.ok, "{:?}", resp.error);
        // Only the calling thread takes the user's groups: a concurrent thread keeps root's.
        let (ping, pinged) = std::sync::mpsc::channel::<()>();
        let (pong, ponged) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            while pinged.recv().is_ok() {
                pong.send(current_groups().unwrap()).unwrap();
            }
        });
        let concurrent = run_as_user(user.clone(), move || {
            ping.send(()).unwrap();
            ponged.recv().unwrap()
        })
        .await
        .unwrap();
        assert_eq!(concurrent, root_groups);
        // The user's groups do not outlive the call, on this thread or on reused blocking threads.
        assert_eq!(current_groups().unwrap(), root_groups);
        let checks: Vec<_> = (0..64)
            .map(|_| tokio::task::spawn_blocking(|| current_groups().unwrap()))
            .collect();
        for check in checks {
            assert_eq!(check.await.unwrap(), root_groups);
        }

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn inline_write_and_read_roundtrip_empty_exact_cap_and_truncate() {
        let dir = test_path("inline-roundtrip");
        std::fs::create_dir(&dir).unwrap();
        let file_path = dir.join("sample.bin");
        let file_str = file_path.to_string_lossy().into_owned();

        let (resp, written) = write_file_inline(&file_str, Vec::new(), None, None).await;
        assert!(resp.ok, "{:?}", resp.error);
        assert_eq!(written, 0);
        let (resp, read_bytes) = read_file_inline(&file_str, FS_INLINE_MAX_BYTES as u64).await;
        assert!(resp.ok, "{:?}", resp.error);
        assert_eq!(read_bytes, 0);
        assert!(matches!(resp.data, Some(FsResponseData::Data(ref d)) if d.is_empty()));

        let exact_max = vec![0xAB; FS_INLINE_MAX_BYTES];
        let (resp, written) = write_file_inline(&file_str, exact_max.clone(), None, None).await;
        assert!(resp.ok, "{:?}", resp.error);
        assert_eq!(written, FS_INLINE_MAX_BYTES);
        let (resp, read_bytes) = read_file_inline(&file_str, FS_INLINE_MAX_BYTES as u64).await;
        assert!(resp.ok, "{:?}", resp.error);
        assert_eq!(read_bytes, FS_INLINE_MAX_BYTES);
        assert!(matches!(resp.data, Some(FsResponseData::Data(ref d)) if *d == exact_max));

        let smaller = vec![0x42; 4096];
        let (resp, written) = write_file_inline(&file_str, smaller.clone(), None, None).await;
        assert!(resp.ok, "{:?}", resp.error);
        assert_eq!(written, smaller.len());
        let (resp, read_bytes) = read_file_inline(&file_str, FS_INLINE_MAX_BYTES as u64).await;
        assert!(resp.ok, "{:?}", resp.error);
        assert_eq!(read_bytes, smaller.len());
        assert!(matches!(resp.data, Some(FsResponseData::Data(ref d)) if *d == smaller));

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn inline_read_enforces_caller_and_server_size_caps() {
        let dir = test_path("inline-caps");
        std::fs::create_dir(&dir).unwrap();
        let small_path = dir.join("small.bin");
        let small_str = small_path.to_string_lossy().into_owned();
        std::fs::write(&small_path, vec![0x42; 4096]).unwrap();

        let (too_large, read_bytes) = read_file_inline(&small_str, 1024).await;
        assert!(too_large.ok);
        assert_eq!(read_bytes, 0);
        assert!(matches!(
            too_large.data,
            Some(FsResponseData::TooLarge { size: Some(4096) })
        ));

        let big_path = dir.join("over-cap.bin");
        let big_str = big_path.to_string_lossy().into_owned();
        std::fs::write(&big_path, vec![0x55; FS_INLINE_MAX_BYTES + 1]).unwrap();
        let (clamped, read_bytes) =
            read_file_inline(&big_str, (FS_INLINE_MAX_BYTES * 2) as u64).await;
        assert!(clamped.ok);
        assert_eq!(read_bytes, 0);
        assert!(matches!(
            clamped.data,
            Some(FsResponseData::TooLarge { size: Some(s) }) if s == (FS_INLINE_MAX_BYTES + 1) as u64
        ));

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn inline_write_rejects_oversized_payload_without_modifying_target() {
        let dir = test_path("inline-oversized-write");
        std::fs::create_dir(&dir).unwrap();
        let file_path = dir.join("sample.bin");
        let file_str = file_path.to_string_lossy().into_owned();
        let original = vec![0x42; 128];
        std::fs::write(&file_path, &original).unwrap();

        let (oversized_write, written) =
            write_file_inline(&file_str, vec![0xCD; FS_INLINE_MAX_BYTES + 1], None, None).await;
        assert!(!oversized_write.ok);
        assert_eq!(written, 0);
        assert_eq!(std::fs::read(&file_path).unwrap(), original);

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn inline_ops_follow_symlinks_and_reject_dangling_reads() {
        let dir = test_path("inline-symlink");
        std::fs::create_dir(&dir).unwrap();

        let target_path = dir.join("target.txt");
        let target_str = target_path.to_string_lossy().into_owned();
        let (resp, _) = write_file_inline(&target_str, b"secret".to_vec(), None, None).await;
        assert!(resp.ok, "{:?}", resp.error);

        let link_path = dir.join("link.txt");
        std::os::unix::fs::symlink(&target_path, &link_path).unwrap();
        let link_str = link_path.to_string_lossy().into_owned();
        let (resp, _) = read_file_inline(&link_str, FS_INLINE_MAX_BYTES as u64).await;
        assert!(matches!(resp.data, Some(FsResponseData::Data(ref d)) if d == b"secret"));

        let (resp, _) = write_file_inline(&link_str, b"via-link".to_vec(), None, None).await;
        assert!(resp.ok, "{:?}", resp.error);
        assert_eq!(std::fs::read(&target_path).unwrap(), b"via-link");

        let dangling = dir.join("dangling");
        std::os::unix::fs::symlink(dir.join("missing"), &dangling).unwrap();
        let (resp, _) =
            read_file_inline(dangling.to_str().unwrap(), FS_INLINE_MAX_BYTES as u64).await;
        assert!(!resp.ok);

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn path_resize_respects_follow_symlink() {
        let dir = test_path("setstat-size-symlink");
        std::fs::create_dir(&dir).unwrap();

        let target = dir.join("target.txt");
        std::fs::write(&target, b"original").unwrap();
        let link = dir.join("link.txt");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let link_str = link.to_string_lossy().into_owned();

        // A symlink has no length of its own; without following, reject instead
        // of truncating the target.
        let err = apply_path_attrs(
            &link_str,
            false,
            FsSetAttrs {
                size: Some(0),
                ..FsSetAttrs::default()
            },
        )
        .await
        .unwrap_err();
        assert!(err.message.contains("symlink"), "unexpected error: {err:?}");
        assert_eq!(std::fs::read(&target).unwrap(), b"original");

        // Following the link still resizes its target.
        apply_path_attrs(
            &link_str,
            true,
            FsSetAttrs {
                size: Some(0),
                ..FsSetAttrs::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"");

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn directory_handle_metadata_uses_open_descriptor_after_rename() {
        let dir = test_path("dir-handle-rename");
        let moved = test_path("dir-handle-rename-moved");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("child.txt"), b"child").unwrap();
        std::os::unix::fs::symlink("child.txt", dir.join("link")).unwrap();
        let old_path = dir.to_string_lossy().into_owned();

        let mut state = FsState::default();
        let opened = handle_open_dir(7, &mut state, &old_path).await;
        assert!(opened.ok, "{:?}", opened.error);
        let handle = match opened.data {
            Some(FsResponseData::Handle(handle)) => handle,
            other => panic!("expected handle response, got {other:?}"),
        };

        std::fs::rename(&dir, &moved).unwrap();
        std::fs::write(&dir, b"replacement").unwrap();

        let stat = handle_fstat(7, &state, handle).await;
        assert!(stat.ok, "{:?}", stat.error);
        let Some(FsResponseData::Stat(info)) = stat.data else {
            panic!("expected stat response");
        };
        assert_eq!(info.kind, "dir");
        assert_eq!(info.path, old_path);

        let listed = handle_read_dir(7, &state, handle, None).await;
        assert!(listed.ok, "{:?}", listed.error);
        let Some(FsResponseData::List(entries)) = listed.data else {
            panic!("expected list response");
        };
        let child = entries
            .iter()
            .find(|entry| entry.path == format!("{old_path}/child.txt"))
            .expect("original child entry");
        assert_eq!(child.kind, "file");
        assert_eq!(child.size, 5);
        assert_ne!(child.mode, 0);
        let link = entries
            .iter()
            .find(|entry| entry.path == format!("{old_path}/link"))
            .expect("original symlink entry");
        assert_eq!(link.kind, "symlink");

        std::fs::remove_file(&dir).unwrap();
        std::fs::remove_dir_all(&moved).unwrap();
    }

    #[tokio::test]
    async fn inline_ops_handle_directory_fifo_and_zero_length_procfs() {
        let dir = test_path("inline-special");
        std::fs::create_dir(&dir).unwrap();

        let dir_str = dir.to_string_lossy().into_owned();
        let (dir_resp, _) = read_file_inline(&dir_str, FS_INLINE_MAX_BYTES as u64).await;
        assert!(!dir_resp.ok);
        assert!(dir_resp.error.as_deref().unwrap_or("").contains("read:"));

        let fifo_path = dir.join("pipe");
        let fifo_c = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
        let fifo_str = fifo_path.to_string_lossy().into_owned();

        let (fifo_read, fifo_bytes) = read_file_inline(&fifo_str, FS_INLINE_MAX_BYTES as u64).await;
        assert!(fifo_read.ok);
        assert_eq!(fifo_bytes, 0);
        assert!(matches!(
            fifo_read.data,
            Some(FsResponseData::TooLarge { size: None })
        ));

        let (fifo_write, written) =
            write_file_inline(&fifo_str, b"hello".to_vec(), None, None).await;
        assert!(!fifo_write.ok);
        assert_eq!(written, 0);
        assert!(fifo_write.error.as_deref().unwrap_or("").contains("seek:"));

        let mut reader = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo_path)
            .unwrap();
        let (fifo_write_with_reader, written) =
            write_file_inline(&fifo_str, vec![0xAA; FS_INLINE_MAX_BYTES], None, None).await;
        assert!(!fifo_write_with_reader.ok);
        assert_eq!(written, 0);
        assert!(
            fifo_write_with_reader
                .error
                .as_deref()
                .unwrap_or("")
                .contains("seek:")
        );
        let mut probe = [0u8; 16];
        match reader.read(&mut probe) {
            Ok(0) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            other => panic!("expected no bytes on FIFO reader, got {other:?}"),
        }

        if Path::new("/proc/version").exists() {
            let (proc_resp, proc_bytes) =
                read_file_inline("/proc/version", FS_INLINE_MAX_BYTES as u64).await;
            assert!(proc_resp.ok, "{:?}", proc_resp.error);
            assert!(proc_bytes > 0);
            assert!(matches!(
                proc_resp.data,
                Some(FsResponseData::Data(ref d)) if !d.is_empty()
            ));
        }

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn inline_write_open_nonblock_rejects_readerless_fifo_without_precheck() {
        let dir = test_path("inline-fifo-toctou");
        std::fs::create_dir(&dir).unwrap();

        let fifo_path = dir.join("pipe");
        let fifo_c = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
        let fifo_str = fifo_path.to_string_lossy().into_owned();

        let err = open_write_target(&fifo_str).unwrap_err();
        assert!(err.message.contains("seek:"), "unexpected error: {err:?}");

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn inline_read_and_write_run_in_tracked_tasks_and_deliver_exact_cap_responses() {
        let dir = test_path("inline-tracked-task");
        std::fs::create_dir(&dir).unwrap();
        let file_path = dir.join("exact.bin");
        let file_str = file_path.to_string_lossy().into_owned();
        let payload = vec![0x5A; FS_INLINE_MAX_BYTES];

        let state = FsState::default();
        let (tx, mut rx) = SessionOutputSender::channel();

        let mut out_buf = Vec::new();
        let outcome = handle_write_file(
            1,
            PROTOCOL_VERSION,
            FsWriteFileRequest {
                path: file_str.clone(),
                data: payload.clone(),
            },
            &state,
            &mut out_buf,
            &tx,
            None,
        )
        .unwrap();
        assert!(out_buf.is_empty());
        assert!(outcome.is_some());

        let write_env = rx.recv().await.unwrap();
        assert_eq!(write_env.id, 1);
        let SessionOutput::Raw(write_raw) = write_env.output else {
            panic!("expected raw response for inline write");
        };
        assert_eq!(write_raw.activity.fs_bytes, FS_INLINE_MAX_BYTES);
        assert!(matches!(
            write_raw.completion,
            Some(RawSessionCompletion::FsRead)
        ));
        let write_msg = decode_raw_output(SessionOutput::Raw(write_raw));
        let write_resp: FsResponse = write_msg.payload().unwrap();
        assert!(write_resp.ok, "{:?}", write_resp.error);

        let _read_session = handle_read_file(
            2,
            PROTOCOL_VERSION,
            FsReadFileRequest {
                path: file_str.clone(),
                max_bytes: FS_INLINE_MAX_BYTES as u64,
            },
            &tx,
        );

        let read_env = rx.recv().await.unwrap();
        assert_eq!(read_env.id, 2);
        let SessionOutput::Raw(read_raw) = read_env.output else {
            panic!("expected raw response for inline read");
        };
        assert_eq!(read_raw.activity.fs_bytes, FS_INLINE_MAX_BYTES);
        assert!(matches!(
            read_raw.completion,
            Some(RawSessionCompletion::FsRead)
        ));
        let read_msg = decode_raw_output(SessionOutput::Raw(read_raw));
        let read_resp: FsResponse = read_msg.payload().unwrap();
        assert!(read_resp.ok, "{:?}", read_resp.error);
        assert!(matches!(read_resp.data, Some(FsResponseData::Data(d)) if d == payload));

        let mut out_buf = Vec::new();
        let oversized = handle_write_file(
            3,
            PROTOCOL_VERSION,
            FsWriteFileRequest {
                path: file_str,
                data: vec![0xFF; FS_INLINE_MAX_BYTES + 1],
            },
            &state,
            &mut out_buf,
            &tx,
            None,
        )
        .unwrap();
        assert!(oversized.is_none());
        let err_msg = codec::try_decode_from_buf(&mut out_buf).unwrap().unwrap();
        let err_resp: FsResponse = err_msg.payload().unwrap();
        assert!(!err_resp.ok);
        assert_eq!(std::fs::read(&file_path).unwrap(), payload);

        std::fs::remove_dir_all(dir).unwrap();
    }

    fn decode_raw_output(output: SessionOutput) -> Message {
        let SessionOutput::Raw(mut output) = output else {
            panic!("expected raw control frame");
        };
        codec::try_decode_from_buf(&mut output.frame)
            .unwrap()
            .unwrap()
    }

    #[tokio::test]
    async fn file_attr_times_use_the_descriptor_not_the_original_path() {
        let path = test_path("fsetstat-times");
        let moved = test_path("fsetstat-times-moved");
        let mut file = tokio::fs::File::create(&path).await.unwrap();

        apply_file_attrs(
            &mut file,
            FsSetAttrs {
                atime: Some(1_000),
                mtime: Some(2_000),
                ..FsSetAttrs::default()
            },
        )
        .await
        .unwrap();

        // Move the open file away and put another file at its old path.
        tokio::fs::rename(&path, &moved).await.unwrap();
        let mut replacement = tokio::fs::File::create(&path).await.unwrap();
        apply_file_attrs(
            &mut replacement,
            FsSetAttrs {
                atime: Some(4_000),
                mtime: Some(5_000),
                ..FsSetAttrs::default()
            },
        )
        .await
        .unwrap();
        drop(replacement);

        // An omitted mtime must come from this descriptor, not the replacement.
        apply_file_attrs(
            &mut file,
            FsSetAttrs {
                atime: Some(3_000),
                ..FsSetAttrs::default()
            },
        )
        .await
        .unwrap();
        let meta = file.metadata().await.unwrap();
        assert_eq!(meta.atime(), 3_000);
        assert_eq!(meta.mtime(), 2_000);

        // The original path is gone; the open descriptor still updates.
        tokio::fs::remove_file(&path).await.unwrap();
        apply_file_attrs(
            &mut file,
            FsSetAttrs {
                mtime: Some(6_000),
                ..FsSetAttrs::default()
            },
        )
        .await
        .unwrap();
        let meta = file.metadata().await.unwrap();
        assert_eq!(meta.atime(), 3_000, "an omitted time must be preserved");
        assert_eq!(meta.mtime(), 6_000);

        drop(file);
        tokio::fs::remove_file(&moved).await.unwrap();
    }

    #[tokio::test]
    async fn stat_missing_path_reports_not_found() {
        let dir = tempfile::tempdir().unwrap();

        let resp = respond(
            &mut FsState::default(),
            FsOp::Stat {
                path: path_string(dir.path().join("missing")),
                follow_symlink: true,
            },
        )
        .await;

        // Released clients match on this text, so it must not change.
        assert_eq!(
            resp.error.as_deref(),
            Some("stat: No such file or directory (os error 2)")
        );
        assert_os_failure(&resp, "stat", FsErrorKind::NotFound, libc::ENOENT, "ENOENT");
    }

    #[tokio::test]
    async fn stat_through_a_file_reports_not_directory() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, b"data").unwrap();

        let resp = respond(
            &mut FsState::default(),
            FsOp::Stat {
                path: path_string(file.join("child")),
                follow_symlink: true,
            },
        )
        .await;

        assert_os_failure(
            &resp,
            "stat",
            FsErrorKind::NotDirectory,
            libc::ENOTDIR,
            "ENOTDIR",
        );
    }

    #[tokio::test]
    async fn remove_dir_on_non_empty_directory_reports_not_empty() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("child"), b"data").unwrap();

        let resp = respond(
            &mut FsState::default(),
            FsOp::RemoveDir {
                path: path_string(&target),
                recursive: false,
            },
        )
        .await;

        assert_os_failure(
            &resp,
            "remove_dir",
            FsErrorKind::NotEmpty,
            libc::ENOTEMPTY,
            "ENOTEMPTY",
        );
        assert_eq!(std::fs::read(target.join("child")).unwrap(), b"data");
    }

    #[tokio::test]
    async fn remove_dir_on_a_file_reports_not_directory() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, b"data").unwrap();

        let resp = respond(
            &mut FsState::default(),
            FsOp::RemoveDir {
                path: path_string(&file),
                recursive: false,
            },
        )
        .await;

        assert_os_failure(
            &resp,
            "remove_dir",
            FsErrorKind::NotDirectory,
            libc::ENOTDIR,
            "ENOTDIR",
        );
        assert!(file.exists());
    }

    #[tokio::test]
    async fn remove_on_a_directory_reports_is_directory() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::create_dir(&target).unwrap();

        let resp = respond(
            &mut FsState::default(),
            FsOp::Remove {
                path: path_string(&target),
            },
        )
        .await;

        assert_os_failure(
            &resp,
            "remove",
            FsErrorKind::IsDirectory,
            libc::EISDIR,
            "EISDIR",
        );
        assert!(target.exists());
    }

    #[tokio::test]
    async fn resize_on_symlink_without_following_reports_loop() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        let link = dir.path().join("link");
        std::fs::write(&target, b"data").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let resp = respond(
            &mut FsState::default(),
            FsOp::SetStat {
                path: path_string(&link),
                follow_symlink: false,
                attrs: FsSetAttrs {
                    size: Some(0),
                    ..Default::default()
                },
            },
        )
        .await;

        assert!(!resp.ok);
        assert_eq!(
            resp.error.as_deref(),
            Some("setstat: resize on symlink without following is not supported")
        );
        assert_eq!(resp.error_kind, Some(FsErrorKind::Io));
        assert_eq!(resp.errno, Some(libc::ELOOP));
        assert_eq!(resp.errno_name.as_deref(), Some("ELOOP"));
        assert_eq!(std::fs::read(&target).unwrap(), b"data");
    }

    #[tokio::test]
    async fn create_new_on_existing_file_reports_already_exists() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, b"data").unwrap();

        let resp = respond(
            &mut FsState::default(),
            FsOp::OpenFile {
                path: path_string(&file),
                options: FsOpenOptions {
                    write: true,
                    create_new: true,
                    ..Default::default()
                },
            },
        )
        .await;

        assert_os_failure(
            &resp,
            "open",
            FsErrorKind::AlreadyExists,
            libc::EEXIST,
            "EEXIST",
        );
        assert_eq!(std::fs::read(&file).unwrap(), b"data");
    }

    #[tokio::test]
    async fn inline_read_of_directory_reports_is_directory() {
        let dir = tempfile::tempdir().unwrap();

        let (resp, _) =
            read_file_inline(dir.path().to_str().unwrap(), FS_INLINE_MAX_BYTES as u64).await;

        assert_os_failure(
            &resp,
            "read",
            FsErrorKind::IsDirectory,
            libc::EISDIR,
            "EISDIR",
        );
    }

    #[tokio::test]
    async fn list_missing_directory_reports_not_found() {
        let dir = tempfile::tempdir().unwrap();

        let resp = respond(
            &mut FsState::default(),
            FsOp::List {
                path: path_string(dir.path().join("missing")),
            },
        )
        .await;

        assert_os_failure(
            &resp,
            "readdir: opendir",
            FsErrorKind::NotFound,
            libc::ENOENT,
            "ENOENT",
        );
    }

    #[tokio::test]
    async fn open_as_unprivileged_user_reports_permission_denied() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, b"data").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();

        // Root bypasses permission bits, so it has to switch to an unprivileged identity.
        let is_root = unsafe { libc::geteuid() } == 0;
        let resp = respond(
            &mut FsState::default(),
            FsOp::OpenFile {
                path: path_string(&file),
                options: FsOpenOptions {
                    read: true,
                    user: is_root.then(|| "nobody".to_string()),
                    ..Default::default()
                },
            },
        )
        .await;

        assert_os_failure(
            &resp,
            "open",
            FsErrorKind::PermissionDenied,
            libc::EACCES,
            "EACCES",
        );
    }

    #[tokio::test]
    async fn streaming_write_to_a_full_device_reports_no_space() {
        let mut state = FsState::default();
        let handle = open_handle(
            &mut state,
            "/dev/full",
            FsOpenOptions {
                write: true,
                ..Default::default()
            },
        )
        .await;
        let (tx, _rx) = SessionOutputSender::channel();
        let mut out = Vec::new();
        let request = FsRequest {
            op: FsOp::Write {
                handle,
                offset: 0,
                len: None,
            },
            bulk: None,
        };
        let session = handle_fs_request(2, PROTOCOL_VERSION, request, &mut state, &mut out, &tx)
            .await
            .unwrap();
        let Some(FsStreamSession::Write(mut session)) = session else {
            panic!("expected a write session");
        };

        let data = FsData {
            data: b"data".to_vec(),
        };
        assert!(
            !handle_fs_data(2, data, &mut session, &mut out)
                .await
                .unwrap()
        );
        let eof = FsData { data: Vec::new() };
        assert!(
            handle_fs_data(2, eof, &mut session, &mut out)
                .await
                .unwrap()
        );

        assert_os_failure(
            &decode_response(&mut out),
            "flush",
            FsErrorKind::NoSpace,
            libc::ENOSPC,
            "ENOSPC",
        );
    }

    #[tokio::test]
    async fn streaming_read_of_a_directory_reports_is_directory() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = FsState::default();
        let handle = open_handle(
            &mut state,
            dir.path().to_str().unwrap(),
            FsOpenOptions {
                read: true,
                ..Default::default()
            },
        )
        .await;
        let (file, _, _) = state.file(1, handle, true, false).unwrap();
        let (tx, mut rx) = SessionOutputSender::channel();

        handle_read_stream(2, PROTOCOL_VERSION, file, 0, None, &tx).await;

        let resp: FsResponse = decode_raw_output(rx.recv().await.unwrap().output)
            .payload()
            .unwrap();
        assert_os_failure(
            &resp,
            "read",
            FsErrorKind::IsDirectory,
            libc::EISDIR,
            "EISDIR",
        );
    }

    #[test]
    fn classification_maps_errno_then_kind() {
        for (errno, kind, name) in [
            (libc::ENOSPC, FsErrorKind::NoSpace, Some("ENOSPC")),
            (libc::EFBIG, FsErrorKind::TooLarge, Some("EFBIG")),
            (libc::EINVAL, FsErrorKind::InvalidInput, Some("EINVAL")),
            (libc::EPERM, FsErrorKind::PermissionDenied, Some("EPERM")),
            (libc::ELOOP, FsErrorKind::Io, Some("ELOOP")),
            (libc::ENAMETOOLONG, FsErrorKind::Io, Some("ENAMETOOLONG")),
            (libc::EROFS, FsErrorKind::Io, Some("EROFS")),
            (libc::EXDEV, FsErrorKind::Io, Some("EXDEV")),
            (4095, FsErrorKind::Io, None),
        ] {
            let error = std::io::Error::from_raw_os_error(errno);
            let resp = error_response(FsFailure::io("stage", error).context("outer"));

            let error = std::io::Error::from_raw_os_error(errno);
            assert_eq!(resp.error, Some(format!("outer: stage: {error}")));
            assert_eq!(resp.error_kind, Some(kind));
            assert_eq!(resp.errno, Some(errno));
            assert_eq!(resp.errno_name.as_deref(), name);
        }

        for (error_kind, kind) in [
            (
                std::io::ErrorKind::PermissionDenied,
                FsErrorKind::PermissionDenied,
            ),
            (std::io::ErrorKind::WriteZero, FsErrorKind::Io),
        ] {
            let resp = error_response(FsFailure::io("stage", std::io::Error::from(error_kind)));

            assert_eq!(resp.error_kind, Some(kind));
            assert_eq!(resp.errno, None);
            assert_eq!(resp.errno_name, None);
        }
    }

    #[tokio::test]
    async fn protocol_state_errors_stay_unclassified() {
        let resp = respond(&mut FsState::default(), FsOp::CloseHandle { handle: 7 }).await;

        assert!(!resp.ok);
        assert_eq!(resp.error.as_deref(), Some("close: invalid handle: 7"));
        assert_eq!(resp.error_kind, None);
        assert_eq!(resp.errno, None);
        assert_eq!(resp.errno_name, None);
    }

    #[test]
    fn user_lookup_os_failures_are_classified() {
        run_isolated("fs::tests::user_lookup_os_failures_are_classified", async {
            let dir = tempfile::tempdir().unwrap();
            let path = path_string(dir.path().join("entry"));
            let mut state = FsState::default();
            let _exhausted = ExhaustedDescriptors::new();

            for (user, stage) in [
                (
                    "nobody",
                    "exec session error: failed to resolve guest user \"nobody\"",
                ),
                (
                    "65534",
                    "exec session error: failed to resolve guest uid 65534",
                ),
            ] {
                for op in ops_as_user(&path, user) {
                    let resp = respond(&mut state, op).await;

                    assert_os_failure(&resp, stage, FsErrorKind::Io, libc::EMFILE, "EMFILE");
                }
            }
        });
    }

    #[test]
    fn agentd_errors_are_classified_only_when_they_carry_an_os_error() {
        let os_error = || std::io::Error::from_raw_os_error(libc::EMFILE);
        for (error, message) in [
            (
                AgentdError::AccountLookup {
                    context: "lookup".to_string(),
                    source: os_error(),
                },
                format!("exec session error: lookup: {}", os_error()),
            ),
            (
                AgentdError::Io(os_error()),
                format!("io error: {}", os_error()),
            ),
            (
                AgentdError::Nix(nix::errno::Errno::EMFILE),
                format!("nix error: {}", nix::errno::Errno::EMFILE),
            ),
        ] {
            let resp = error_response(error);

            assert_eq!(resp.error, Some(message));
            assert_eq!(resp.error_kind, Some(FsErrorKind::Io));
            assert_eq!(resp.errno, Some(libc::EMFILE));
            assert_eq!(resp.errno_name.as_deref(), Some("EMFILE"));
        }

        let resp = error_response(AgentdError::ExecSession("invalid spec".to_string()));
        assert_eq!(
            resp.error.as_deref(),
            Some("exec session error: invalid spec")
        );
        assert_eq!(resp.error_kind, None);
        assert_eq!(resp.errno, None);
        assert_eq!(resp.errno_name, None);
    }

    #[tokio::test]
    async fn unresolvable_users_stay_unclassified() {
        let dir = tempfile::tempdir().unwrap();
        let path = path_string(dir.path().join("entry"));

        for (user, error) in [
            (
                "msb-missing",
                "exec session error: guest user not found: msb-missing",
            ),
            (
                "0:msb-missing",
                "exec session error: guest group not found: msb-missing",
            ),
            (":0", "exec session error: user spec has empty user"),
            ("0:", "exec session error: user spec has empty group"),
            (
                "a\0b",
                "exec session error: invalid guest user name: \
                 nul byte found in provided data at position: 1",
            ),
            (
                "0:a\0b",
                "exec session error: invalid guest group name: \
                 nul byte found in provided data at position: 1",
            ),
        ] {
            for op in ops_as_user(&path, user) {
                let resp = respond(&mut FsState::default(), op).await;

                assert!(!resp.ok);
                assert_eq!(resp.error.as_deref(), Some(error));
                assert_eq!(resp.error_kind, None);
                assert_eq!(resp.errno, None);
                assert_eq!(resp.errno_name, None);
            }
        }
    }

    #[tokio::test]
    async fn successful_responses_carry_no_error_fields() {
        let dir = tempfile::tempdir().unwrap();

        let resp = respond(
            &mut FsState::default(),
            FsOp::Stat {
                path: path_string(dir.path()),
                follow_symlink: true,
            },
        )
        .await;

        assert!(resp.ok, "{:?}", resp.error);
        assert_eq!(resp.error, None);
        assert_eq!(resp.error_kind, None);
        assert_eq!(resp.errno, None);
        assert_eq!(resp.errno_name, None);
    }

    /// Sends one request through the dispatcher and decodes its inline response.
    async fn respond(state: &mut FsState, op: FsOp) -> FsResponse {
        let (tx, _rx) = SessionOutputSender::channel();
        let mut out = Vec::new();
        let request = FsRequest { op, bulk: None };

        let session = handle_fs_request(1, PROTOCOL_VERSION, request, state, &mut out, &tx)
            .await
            .unwrap();
        assert!(session.is_none(), "expected an inline response");

        decode_response(&mut out)
    }

    /// Every operation that accepts a user, each creating `path` as `user`.
    fn ops_as_user(path: &str, user: &str) -> [FsOp; 3] {
        let path = path.to_string();
        let user = Some(user.to_string());
        [
            FsOp::OpenFile {
                path: path.clone(),
                options: FsOpenOptions {
                    write: true,
                    create: true,
                    user: user.clone(),
                    ..Default::default()
                },
            },
            FsOp::Mkdir {
                path: path.clone(),
                mode: None,
                user: user.clone(),
            },
            FsOp::Symlink {
                target: "target".to_string(),
                link_path: path,
                user,
            },
        ]
    }

    async fn open_handle(state: &mut FsState, path: &str, options: FsOpenOptions) -> u64 {
        let path = path.to_string();
        let resp = respond(state, FsOp::OpenFile { path, options }).await;
        let Some(FsResponseData::Handle(handle)) = resp.data else {
            panic!("expected a file handle, got {resp:?}");
        };
        handle
    }

    fn decode_response(out: &mut Vec<u8>) -> FsResponse {
        codec::try_decode_from_buf(out)
            .unwrap()
            .unwrap()
            .payload()
            .unwrap()
    }

    fn path_string(path: impl AsRef<Path>) -> String {
        path.as_ref().to_string_lossy().into_owned()
    }

    #[track_caller]
    fn assert_os_failure(
        resp: &FsResponse,
        stage: &str,
        kind: FsErrorKind,
        errno: i32,
        errno_name: &str,
    ) {
        let error = std::io::Error::from_raw_os_error(errno);
        assert!(!resp.ok);
        assert_eq!(resp.error, Some(format!("{stage}: {error}")));
        assert_eq!(resp.error_kind, Some(kind));
        assert_eq!(resp.errno, Some(errno));
        assert_eq!(resp.errno_name.as_deref(), Some(errno_name));
    }

    fn test_path(name: &str) -> std::path::PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("msb-agentd-{name}-{}-{unique}", std::process::id()))
    }
}
