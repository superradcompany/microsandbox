//! Filesystem operations prepare a resource and retain the selected runtime.
//!
//! Idle facades retain identity/context through a weak receiver binding. Local
//! operations use the selected run's existing client; remote operations preserve
//! provider dispatch. Open files and streams retain their run until completion,
//! explicit close, or bounded best-effort cleanup.

use std::{path::Path, sync::Arc};

use bytes::Bytes;
use futures::future::BoxFuture;
use microsandbox_agent_client::AgentFrame;
use microsandbox_protocol::{
    bulk::{
        BulkAccepted, BulkCancel, BulkCancelReason, BulkCredit, BulkFinish, BulkFlow, BulkKind,
        BulkOffer, BulkReceiveState, BulkRecord, BulkSendState,
    },
    fs::{FS_CHUNK_SIZE, FsData, FsEntryInfo, FsResponse},
    message::{Message, MessageType},
};
use tokio::sync::{Mutex, mpsc};

use crate::{
    MicrosandboxError, MicrosandboxResult,
    agent::{AGENT_CONNECT_TIMEOUT, AgentConnection},
    context::Context,
    error::{Operation, UnsupportedReason},
};

use super::{
    Sandbox,
    agent_lease::PreparedAgent,
    state::{RuntimeSession, WeakSandbox},
};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Largest known filesystem write that stays on the legacy inline exchange.
///
/// Raw bulk wins once payload work can amortize its offer, acceptance, credit, finish, and terminal
/// lifecycle. Below this cutoff the already-supported inline exchange has lower fixed latency.
const FS_INLINE_WRITE_MAX: u64 = 16 * 1024;

/// First guest generation with safe no-follow resizes and descriptor-based handle metadata.
const FS_METADATA_GENERATION: u8 = 15;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Lightweight filesystem facade. Construction performs no I/O and retains no run.
#[derive(Clone)]
pub struct SandboxFsOps {
    backend: Arc<dyn Context>,
    name: String,
    resource: Option<WeakSandbox>,
}

/// Internal agent handles never cross the public SDK boundary.
pub(crate) type AgentFsHandle = u64;

/// Agent selection shared by existing backend dispatch and receiver-bound I/O.
pub(crate) trait FsAgentSource: Send + Sync {
    fn retained_runtime(&self) -> Option<Arc<RuntimeSession>> {
        None
    }

    fn fs_agent<'a>(&'a self, name: &'a str) -> BoxFuture<'a, MicrosandboxResult<AgentConnection>>;
}

struct FsOperation {
    backend: Arc<dyn Context>,
    runtime: Option<Arc<RuntimeSession>>,
    connection: std::sync::Mutex<Option<AgentConnection>>,
}

/// A filesystem entry returned from listing or stat operations.
#[derive(Debug, Clone)]
pub struct FsEntry {
    /// Path of the entry.
    pub path: String,

    /// Kind of entry.
    pub kind: FsEntryKind,

    /// Size in bytes.
    pub size: u64,

    /// Unix permission bits.
    pub mode: u32,

    /// Owner user ID.
    pub uid: u32,

    /// Owner group ID.
    pub gid: u32,

    /// Last access time.
    pub accessed: Option<chrono::DateTime<chrono::Utc>>,

    /// Last modification time.
    pub modified: Option<chrono::DateTime<chrono::Utc>>,
}

/// Kind of filesystem entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsEntryKind {
    /// Regular file.
    File,

    /// Directory.
    Directory,

    /// Symbolic link.
    Symlink,

    /// Other (device, socket, etc.).
    Other,
}

/// Metadata about a filesystem entry.
#[derive(Debug, Clone)]
pub struct FsMetadata {
    /// Kind of entry.
    pub kind: FsEntryKind,

    /// Size in bytes.
    pub size: u64,

    /// Unix permission bits.
    pub mode: u32,

    /// Owner user ID.
    pub uid: u32,

    /// Owner group ID.
    pub gid: u32,

    /// Whether the entry is read-only.
    pub readonly: bool,

    /// Last access time.
    pub accessed: Option<chrono::DateTime<chrono::Utc>>,

    /// Last modification time.
    pub modified: Option<chrono::DateTime<chrono::Utc>>,

    /// Creation time.
    pub created: Option<chrono::DateTime<chrono::Utc>>,
}

/// A streaming reader for file data from the sandbox.
pub struct FsReadStream {
    id: u32,
    rx: mpsc::Receiver<AgentFrame>,
    // Holds the per-call agent connection alive for the duration of the stream.
    // Without this the AgentClient's reader task would be dropped after
    // `fs_read_stream` returns and `rx` would receive nothing.
    client: Option<Arc<AgentConnection>>,
    close_handle: Option<AgentFsHandle>,
    /// Set only after a terminal `FsResponse`; channel closure alone is an error.
    finished: bool,
    bulk: Option<BulkReceiveState>,
    bulk_finish_seen: bool,
    runtime: Option<Arc<RuntimeSession>>,
    pub(super) file: Option<Arc<super::fs_handle::FsHandleState>>,
    executor: Option<tokio::runtime::Handle>,
}

/// A streaming writer for file data to the sandbox.
pub struct FsWriteSink {
    id: u32,
    client: Arc<AgentConnection>,
    protocol: Mutex<Option<FsWriteProtocol>>,
    close_handle: Option<AgentFsHandle>,
    finished: bool,
    bulk_active: bool,
    retention: std::sync::Mutex<FsRetention>,
    cleanup_started: std::sync::atomic::AtomicBool,
}

struct FsRetention {
    runtime: Option<Arc<RuntimeSession>>,
    file: Option<Arc<super::fs_handle::FsHandleState>>,
}

enum FsWriteProtocol {
    Legacy {
        rx: mpsc::Receiver<AgentFrame>,
    },
    Bulk {
        rx: mpsc::Receiver<AgentFrame>,
        sender: BulkSendState,
    },
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SandboxFsOps {
    /// Creation validates the ready guest before publishing Running. Using the
    /// public facade here would wait for that very publication. Only the startup
    /// owner may call this path, with its already established run-bound session.
    pub(crate) async fn stat_prepared(
        sandbox: &Sandbox,
        path: &str,
    ) -> MicrosandboxResult<Result<FsMetadata, String>> {
        let operation = match sandbox.open_prepared_agent().await? {
            PreparedAgent::Direct(lease) => FsOperation {
                backend: sandbox.backend.clone(),
                runtime: Some(lease.session),
                connection: std::sync::Mutex::new(Some(lease.connection)),
            },
            PreparedAgent::Fallback(session) => FsOperation {
                backend: sandbox.backend.clone(),
                runtime: Some(session),
                connection: std::sync::Mutex::new(None),
            },
        };
        agent::stat_answer(&operation, sandbox.name(), path).await
    }

    pub(crate) fn new(sandbox: &Sandbox) -> Self {
        Self {
            backend: sandbox.backend.clone(),
            name: sandbox.name().to_owned(),
            resource: Some(WeakSandbox::new(sandbox)),
        }
    }

    /// Provider-oriented path dispatch without a resource owner. SDK resource
    /// wrappers must use Sandbox::fs so preparation and identity are retained.
    #[doc(hidden)]
    pub fn with_backend(backend: Arc<dyn Context>, name: &str) -> Self {
        Self {
            backend,
            name: name.to_owned(),
            resource: None,
        }
    }

    async fn prepare(&self) -> MicrosandboxResult<FsOperation> {
        match &self.resource {
            Some(resource) => {
                let sandbox = resource.upgrade()?;
                match sandbox.open_agent().await? {
                    PreparedAgent::Direct(lease) => Ok(FsOperation {
                        backend: self.backend.clone(),
                        runtime: Some(lease.session),
                        connection: std::sync::Mutex::new(Some(lease.connection)),
                    }),
                    PreparedAgent::Fallback(session) => Ok(FsOperation {
                        backend: self.backend.clone(),
                        runtime: Some(session),
                        connection: std::sync::Mutex::new(None),
                    }),
                }
            }
            None => Ok(FsOperation {
                backend: self.backend.clone(),
                runtime: None,
                connection: std::sync::Mutex::new(None),
            }),
        }
    }

    fn require_owned_handle_support(&self, operation: Operation) -> MicrosandboxResult<()> {
        #[cfg(feature = "local")]
        if self.backend.as_local().is_some() {
            return if self.resource.is_some() {
                Ok(())
            } else {
                Err(MicrosandboxError::unsupported(
                    operation,
                    UnsupportedReason::UseInstead(Operation::SandboxFs),
                ))
            };
        }
        Err(MicrosandboxError::local_only(operation))
    }

    //----------------------------------------------------------------------------------------------
    // Read Operations
    //----------------------------------------------------------------------------------------------

    /// Read an entire file from the guest filesystem into memory.
    pub async fn read(&self, path: &str) -> MicrosandboxResult<Bytes> {
        let operation = self.prepare().await?;
        if operation.uses_direct_agent() {
            return agent::read(&operation, &self.name, path).await;
        }
        self.backend
            .sandbox_ops()
            .fs_read(self.backend.clone(), &self.name, path)
            .await
    }

    /// Read an entire file from the guest filesystem as a UTF-8 string.
    pub async fn read_to_string(&self, path: &str) -> MicrosandboxResult<String> {
        let data = self.read(path).await?;
        String::from_utf8(Vec::from(data))
            .map_err(|e| MicrosandboxError::SandboxFsOps(format!("invalid utf-8: {e}")))
    }

    /// Read a file with streaming.
    ///
    /// Returns an [`FsReadStream`] that yields chunks of data as they arrive.
    pub async fn read_stream(&self, path: &str) -> MicrosandboxResult<FsReadStream> {
        let operation = self.prepare().await?;
        let mut stream = if operation.uses_direct_agent() {
            agent::read_stream(&operation, &self.name, path).await?
        } else {
            self.backend
                .sandbox_ops()
                .fs_read_stream(self.backend.clone(), &self.name, path)
                .await?
        };
        stream.runtime = operation.runtime;
        Ok(stream)
    }

    /// Read an entire open file handle into memory.
    pub async fn read_handle(
        &self,
        handle: &FsHandle,
        offset: u64,
        len: Option<u64>,
    ) -> MicrosandboxResult<Bytes> {
        handle.read(offset, len).await
    }

    /// Read an open file handle with streaming.
    pub async fn read_handle_stream(
        &self,
        handle: &FsHandle,
        offset: u64,
        len: Option<u64>,
    ) -> MicrosandboxResult<FsReadStream> {
        handle.read_stream(offset, len).await
    }

    //----------------------------------------------------------------------------------------------
    // Write Operations
    //----------------------------------------------------------------------------------------------

    /// Write data to a file in the guest, creating it if it doesn't exist.
    pub async fn write(&self, path: &str, data: impl AsRef<[u8]>) -> MicrosandboxResult<()> {
        let operation = self.prepare().await?;
        if operation.uses_direct_agent() {
            return agent::write(&operation, &self.name, path, data.as_ref().to_vec()).await;
        }
        self.backend
            .sandbox_ops()
            .fs_write(
                self.backend.clone(),
                &self.name,
                path,
                data.as_ref().to_vec(),
            )
            .await
    }

    /// Write with streaming.
    ///
    /// Returns an [`FsWriteSink`] for writing data in chunks. Call
    /// [`FsWriteSink::close`] when done writing.
    pub async fn write_stream(&self, path: &str) -> MicrosandboxResult<FsWriteSink> {
        let operation = self.prepare().await?;
        let mut stream = if operation.uses_direct_agent() {
            agent::write_stream(&operation, &self.name, path).await?
        } else {
            self.backend
                .sandbox_ops()
                .fs_write_stream(self.backend.clone(), &self.name, path)
                .await?
        };
        stream
            .retention
            .get_mut()
            .unwrap_or_else(|error| error.into_inner())
            .runtime = operation.runtime;
        Ok(stream)
    }

    /// Write data to an open file handle.
    pub async fn write_handle(
        &self,
        handle: &FsHandle,
        offset: u64,
        data: impl AsRef<[u8]>,
    ) -> MicrosandboxResult<()> {
        handle.write(offset, data).await
    }

    /// Write to an open file handle with streaming.
    pub async fn write_handle_stream(
        &self,
        handle: &FsHandle,
        offset: u64,
        len: Option<u64>,
    ) -> MicrosandboxResult<FsWriteSink> {
        handle.write_stream(offset, len).await
    }

    //----------------------------------------------------------------------------------------------
    // Handle Operations
    //----------------------------------------------------------------------------------------------

    /// Open a file and return an owned, run-bound handle.
    pub async fn open_file(
        &self,
        path: &str,
        options: FsOpenOptions,
    ) -> MicrosandboxResult<FsHandle> {
        self.require_owned_handle_support(Operation::SandboxFsOpenFile)?;
        let operation = self.prepare().await?;
        let client = Arc::new(operation.fs_agent(&self.name).await?);
        FsHandle::open(client, path.to_owned(), Some(options), operation.runtime).await
    }

    /// Open a directory and return an owned, run-bound handle.
    pub async fn open_dir(&self, path: &str) -> MicrosandboxResult<FsHandle> {
        self.open_dir_on_run(path, false).await
    }

    /// Open a directory only if the guest can report metadata through its descriptor.
    #[doc(hidden)]
    pub async fn open_dir_with_descriptor_metadata(
        &self,
        path: &str,
    ) -> MicrosandboxResult<FsHandle> {
        self.open_dir_on_run(path, true).await
    }

    async fn open_dir_on_run(
        &self,
        path: &str,
        require_descriptor_metadata: bool,
    ) -> MicrosandboxResult<FsHandle> {
        self.require_owned_handle_support(Operation::SandboxFsOpenDir)?;
        let operation = self.prepare().await?;
        let client = Arc::new(operation.fs_agent(&self.name).await?);
        if require_descriptor_metadata {
            require_fs_metadata_support(
                &client,
                Operation::SandboxFsOpenDir,
                "directory handle metadata",
            )?;
        }

        FsHandle::open(client, path.to_owned(), None, operation.runtime).await
    }

    /// Close an open file or directory handle.
    pub async fn close_handle(&self, handle: FsHandle) -> MicrosandboxResult<()> {
        handle.close().await
    }

    //----------------------------------------------------------------------------------------------
    // Directory Operations
    //----------------------------------------------------------------------------------------------

    /// List the immediate children of a directory in the guest (non-recursive).
    pub async fn list(&self, path: &str) -> MicrosandboxResult<Vec<FsEntry>> {
        let operation = self.prepare().await?;
        if operation.uses_direct_agent() {
            return agent::list(&operation, &self.name, path).await;
        }
        self.backend
            .sandbox_ops()
            .fs_list(self.backend.clone(), &self.name, path)
            .await
    }

    /// Read the next batch from an open directory handle.
    pub async fn read_dir_handle(
        &self,
        handle: &FsHandle,
        limit: Option<u32>,
    ) -> MicrosandboxResult<Vec<FsEntry>> {
        handle.read_dir(limit).await
    }

    /// Read the next batch from an open directory handle.
    ///
    /// Compatibility alias for [`read_dir_handle`](Self::read_dir_handle).
    pub async fn read_dir(
        &self,
        handle: &FsHandle,
        limit: Option<u32>,
    ) -> MicrosandboxResult<Vec<FsEntry>> {
        self.read_dir_handle(handle, limit).await
    }

    /// Create a directory (and parents).
    pub async fn mkdir(&self, path: &str) -> MicrosandboxResult<()> {
        let operation = self.prepare().await?;
        if operation.uses_direct_agent() {
            return agent::mkdir(&operation, &self.name, path).await;
        }
        self.backend
            .sandbox_ops()
            .fs_mkdir(self.backend.clone(), &self.name, path)
            .await
    }

    /// Remove a directory recursively.
    pub async fn remove_dir(&self, path: &str) -> MicrosandboxResult<()> {
        let operation = self.prepare().await?;
        if operation.uses_direct_agent() {
            return agent::remove(&operation, &self.name, path, true).await;
        }
        self.backend
            .sandbox_ops()
            .fs_remove(self.backend.clone(), &self.name, path, true)
            .await
    }

    /// Remove an empty directory.
    pub async fn remove_empty_dir(&self, path: &str) -> MicrosandboxResult<()> {
        let operation = self.prepare().await?;
        agent::remove_dir(&operation, &self.name, path, false).await
    }

    //----------------------------------------------------------------------------------------------
    // File Operations
    //----------------------------------------------------------------------------------------------

    /// Delete a single file. Use [`remove_dir`](Self::remove_dir) for directories.
    pub async fn remove(&self, path: &str) -> MicrosandboxResult<()> {
        let operation = self.prepare().await?;
        if operation.uses_direct_agent() {
            return agent::remove(&operation, &self.name, path, false).await;
        }
        self.backend
            .sandbox_ops()
            .fs_remove(self.backend.clone(), &self.name, path, false)
            .await
    }

    /// Copy a file within the sandbox.
    pub async fn copy(&self, from: &str, to: &str) -> MicrosandboxResult<()> {
        let operation = self.prepare().await?;
        if operation.uses_direct_agent() {
            return agent::copy(&operation, &self.name, from, to).await;
        }
        self.backend
            .sandbox_ops()
            .fs_copy(self.backend.clone(), &self.name, from, to)
            .await
    }

    /// Rename/move a file or directory.
    pub async fn rename(&self, from: &str, to: &str) -> MicrosandboxResult<()> {
        let operation = self.prepare().await?;
        if operation.uses_direct_agent() {
            return agent::rename(&operation, &self.name, from, to).await;
        }
        self.backend
            .sandbox_ops()
            .fs_rename(self.backend.clone(), &self.name, from, to)
            .await
    }

    /// Read the target of a symbolic link.
    pub async fn read_link(&self, path: &str) -> MicrosandboxResult<String> {
        let operation = self.prepare().await?;
        agent::read_link(&operation, &self.name, path).await
    }

    /// Create a symbolic link.
    pub async fn symlink(&self, target: &str, link_path: &str) -> MicrosandboxResult<()> {
        let operation = self.prepare().await?;
        agent::symlink(&operation, &self.name, target, link_path).await
    }

    /// Resolve a path to its canonical absolute form.
    pub async fn real_path(&self, path: &str) -> MicrosandboxResult<String> {
        let operation = self.prepare().await?;
        agent::real_path(&operation, &self.name, path).await
    }

    //----------------------------------------------------------------------------------------------
    // Metadata
    //----------------------------------------------------------------------------------------------

    /// Get file/directory metadata.
    pub async fn stat(&self, path: &str) -> MicrosandboxResult<FsMetadata> {
        let operation = self.prepare().await?;
        if operation.uses_direct_agent() {
            return agent::stat(&operation, &self.name, path).await;
        }
        self.backend
            .sandbox_ops()
            .fs_stat(self.backend.clone(), &self.name, path)
            .await
    }

    /// Get file/directory metadata, optionally following symlinks.
    pub async fn stat_with_follow(
        &self,
        path: &str,
        follow_symlink: bool,
    ) -> MicrosandboxResult<FsMetadata> {
        let operation = self.prepare().await?;
        agent::stat_with_follow(&operation, &self.name, path, follow_symlink).await
    }

    /// Update file/directory metadata.
    ///
    /// Resizing with `follow_symlink` disabled requires guest generation 15.
    /// Earlier guests return an unsupported error before applying any attributes.
    pub async fn set_stat(
        &self,
        path: &str,
        follow_symlink: bool,
        attrs: FsSetAttrs,
    ) -> MicrosandboxResult<()> {
        let operation = self.prepare().await?;
        agent::set_stat(&operation, &self.name, path, follow_symlink, attrs).await
    }

    /// Get metadata for an open file or directory handle.
    pub async fn stat_handle(&self, handle: &FsHandle) -> MicrosandboxResult<FsMetadata> {
        handle.stat().await
    }

    /// Get metadata for an open file or directory handle.
    ///
    /// Compatibility alias for [`stat_handle`](Self::stat_handle).
    pub async fn fstat(&self, handle: &FsHandle) -> MicrosandboxResult<FsMetadata> {
        self.stat_handle(handle).await
    }

    /// Update metadata for an open file handle.
    pub async fn set_stat_handle(
        &self,
        handle: &FsHandle,
        attrs: FsSetAttrs,
    ) -> MicrosandboxResult<()> {
        handle.set_stat(attrs).await
    }

    /// Update metadata for an open file handle.
    ///
    /// Compatibility alias for [`set_stat_handle`](Self::set_stat_handle).
    pub async fn fset_stat(&self, handle: &FsHandle, attrs: FsSetAttrs) -> MicrosandboxResult<()> {
        self.set_stat_handle(handle, attrs).await
    }

    /// Check whether a file or directory exists at the given path in the guest.
    pub async fn exists(&self, path: &str) -> MicrosandboxResult<bool> {
        let operation = self.prepare().await?;
        if operation.uses_direct_agent() {
            return agent::exists(&operation, &self.name, path).await;
        }
        self.backend
            .sandbox_ops()
            .fs_exists(self.backend.clone(), &self.name, path)
            .await
    }

    //----------------------------------------------------------------------------------------------
    // Host Transfer
    //----------------------------------------------------------------------------------------------

    /// Copy a file from the host into the sandbox.
    pub async fn copy_from_host(
        &self,
        host_path: impl AsRef<Path>,
        guest_path: &str,
    ) -> MicrosandboxResult<()> {
        // Host paths belong to this SDK process; anchor once before preparation yields.
        let host_path = std::path::absolute(host_path.as_ref())?;
        let operation = self.prepare().await?;
        if operation.uses_direct_agent() {
            return agent::copy_from_host(&operation, &self.name, host_path.as_path(), guest_path)
                .await;
        }
        self.backend
            .sandbox_ops()
            .fs_copy_from_host(
                self.backend.clone(),
                &self.name,
                host_path.as_path(),
                guest_path,
            )
            .await
    }

    /// Copy a file from the sandbox to the host.
    ///
    /// The destination is published with an atomic rename after the complete file has been
    /// received. An interrupted copy leaves an existing destination unchanged. Publication uses
    /// buffered host I/O and does not force file or directory metadata to stable storage.
    pub async fn copy_to_host(
        &self,
        guest_path: &str,
        host_path: impl AsRef<Path>,
    ) -> MicrosandboxResult<()> {
        // Host paths belong to this SDK process; anchor once before preparation yields.
        let host_path = std::path::absolute(host_path.as_ref())?;
        let operation = self.prepare().await?;
        if operation.uses_direct_agent() {
            return agent::copy_to_host(&operation, &self.name, guest_path, host_path.as_path())
                .await;
        }
        self.backend
            .sandbox_ops()
            .fs_copy_to_host(
                self.backend.clone(),
                &self.name,
                guest_path,
                host_path.as_path(),
            )
            .await
    }
}

//--------------------------------------------------------------------------------------------------
// Methods: FsReadStream
//--------------------------------------------------------------------------------------------------

impl FsReadStream {
    /// Construct a read stream that closes an owned handle at EOF.
    pub(crate) fn with_connection_and_close(
        id: u32,
        rx: mpsc::Receiver<AgentFrame>,
        client: Arc<AgentConnection>,
        close_handle: Option<AgentFsHandle>,
        bulk: Option<BulkReceiveState>,
    ) -> Self {
        Self {
            id,
            rx,
            client: Some(client),
            close_handle,
            finished: false,
            bulk,
            bulk_finish_seen: false,
            runtime: None,
            file: None,
            executor: tokio::runtime::Handle::try_current().ok(),
        }
    }

    /// Close the read stream, cancelling any in-flight guest read and releasing
    /// an owned handle and retained run.
    ///
    /// Unlike dropping the stream, this waits for the cancellation or handle
    /// close request and reports a delivery failure.
    pub async fn close(&mut self) -> MicrosandboxResult<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        self.discard_unread_frames();
        let bulk = self.bulk.take().is_some();
        let close_handle = self.close_handle.take();
        let client = self.client.take();
        let runtime = self.runtime.take();
        let file = self.file.take();
        self.executor.take();
        match client {
            Some(client) => {
                close_fs_read_cleanup(self.id, client, close_handle, bulk, runtime, file).await
            }
            None => Ok(()),
        }
    }

    /// Receive the next chunk of data.
    ///
    /// Returns `None` when the stream is complete (after `FsResponse`).
    /// Returns an error if the guest reported a failure.
    pub async fn recv(&mut self) -> MicrosandboxResult<Option<Bytes>> {
        let result = self.recv_inner().await;
        if result.is_err() {
            self.schedule_cleanup();
            self.finished = true;
        } else if matches!(result, Ok(None)) {
            self.runtime.take();
            self.file.take();
            self.client.take();
        }
        result
    }

    async fn recv_inner(&mut self) -> MicrosandboxResult<Option<Bytes>> {
        if self.finished {
            return Ok(None);
        }

        while let Some(frame) = self.rx.recv().await {
            match frame {
                AgentFrame::Bulk(record) => {
                    let Some(receiver) = self.bulk.as_mut() else {
                        return self
                            .fail("raw bulk data arrived without filesystem negotiation")
                            .await;
                    };
                    let end = receiver.accept_record(&record).map_err(|error| {
                        MicrosandboxError::SandboxFsOps(format!(
                            "invalid filesystem bulk record: {error}"
                        ))
                    })?;
                    let payload = record.payload;
                    if let Some(credit) = receiver.consume(end).map_err(|error| {
                        MicrosandboxError::SandboxFsOps(format!(
                            "advance filesystem bulk credit: {error}"
                        ))
                    })? {
                        let client = self.client.as_ref().ok_or_else(|| {
                            MicrosandboxError::SandboxFsOps(
                                "filesystem stream client closed".into(),
                            )
                        })?;
                        client
                            .send(self.id, MessageType::BulkCredit, &credit)
                            .await?;
                    }
                    return Ok(Some(payload));
                }
                AgentFrame::Control(msg) => match msg.t {
                    MessageType::FsData => {
                        if self.bulk.is_some() {
                            return self
                                .fail("CBOR filesystem data arrived after raw bulk acceptance")
                                .await;
                        }
                        let chunk: FsData = msg.payload()?;
                        if !chunk.data.is_empty() {
                            return Ok(Some(Bytes::from(chunk.data)));
                        }
                    }
                    MessageType::BulkFinish => {
                        let finish: BulkFinish = msg.payload()?;
                        let Some(receiver) = self.bulk.as_mut() else {
                            return self.fail("bulk finish arrived without negotiation").await;
                        };
                        receiver.accept_finish(finish).map_err(|error| {
                            MicrosandboxError::SandboxFsOps(format!(
                                "invalid filesystem bulk finish: {error}"
                            ))
                        })?;
                        self.bulk_finish_seen = true;
                    }
                    MessageType::BulkCancel => {
                        let cancel: BulkCancel = msg.payload()?;
                        return self
                            .fail(&format!(
                                "filesystem bulk transfer cancelled: {}",
                                cancel.message
                            ))
                            .await;
                    }
                    MessageType::FsResponse | MessageType::CoreError => {
                        let response = filesystem_response(msg);
                        self.finished = true;
                        // Terminal observation releases ownership even if the caller
                        // cancels while the close acknowledgement is pending.
                        let _retained = (self.runtime.take(), self.file.take());
                        let owned_handle = self.close_handle.is_some();
                        let close_result = self.close_owned_handle().await;
                        let resp = response?;
                        if !resp.ok {
                            return Err(MicrosandboxError::SandboxFsOps(
                                resp.error.unwrap_or_else(|| "unknown error".into()),
                            ));
                        }
                        if self.bulk.is_some() && !self.bulk_finish_seen {
                            return Err(MicrosandboxError::SandboxFsOps(
                                "filesystem bulk read completed without an exact finish marker"
                                    .into(),
                            ));
                        }
                        close_result?;
                        if owned_handle && let Some(client) = &self.client {
                            client.finish();
                        }
                        return Ok(None);
                    }
                    _ => {}
                },
            }
        }
        self.finished = true;
        let _retained = (self.runtime.take(), self.file.take());
        self.close_owned_handle().await?;
        Err(MicrosandboxError::SandboxFsOps(
            "filesystem read stream closed before terminal response".into(),
        ))
    }

    fn schedule_cleanup(&mut self) {
        self.discard_unread_frames();
        if self.close_handle.is_none() && self.bulk.is_none() {
            self.runtime.take();
            self.file.take();
            self.client.take();
            return;
        }
        if let Some(client) = self.client.take() {
            spawn_fs_cleanup(
                self.executor.take(),
                self.id,
                client,
                self.close_handle.take(),
                self.bulk.is_some(),
                self.runtime.take(),
                self.file.take(),
            );
        } else {
            self.runtime.take();
            self.file.take();
        }
    }

    /// Collect all remaining data into bytes.
    pub async fn collect(mut self) -> MicrosandboxResult<Bytes> {
        let mut data = Vec::new();
        while let Some(chunk) = self.recv().await? {
            data.extend_from_slice(&chunk);
        }
        Ok(Bytes::from(data))
    }

    async fn close_owned_handle(&mut self) -> MicrosandboxResult<()> {
        if let (Some(client), Some(handle)) = (self.client.as_ref(), self.close_handle.take()) {
            agent::close_handle(client, handle).await?;
        }
        Ok(())
    }

    async fn fail(&mut self, message: &str) -> MicrosandboxResult<Option<Bytes>> {
        self.finished = true;
        self.discard_unread_frames();
        let _retained = (self.runtime.take(), self.file.take());
        let _ = self.close_owned_handle().await;
        Err(MicrosandboxError::SandboxFsOps(message.into()))
    }

    fn discard_unread_frames(&mut self) {
        // Wake the decoder so a full stream queue cannot block the shared reader
        // from delivering the close reply. Release buffers held by queued frames.
        self.rx.close();
        while self.rx.try_recv().is_ok() {}
    }
}

//--------------------------------------------------------------------------------------------------
// Methods: FsWriteSink
//--------------------------------------------------------------------------------------------------

impl FsWriteSink {
    /// Construct a write sink from raw protocol state.
    pub(crate) fn new(
        id: u32,
        client: Arc<AgentConnection>,
        rx: mpsc::Receiver<AgentFrame>,
        close_handle: Option<AgentFsHandle>,
        bulk: Option<BulkSendState>,
    ) -> Self {
        let bulk_active = bulk.is_some();
        let protocol = match bulk {
            Some(sender) => FsWriteProtocol::Bulk { rx, sender },
            None => FsWriteProtocol::Legacy { rx },
        };
        Self {
            id,
            client,
            protocol: Mutex::new(Some(protocol)),
            close_handle,
            finished: false,
            bulk_active,
            retention: std::sync::Mutex::new(FsRetention {
                runtime: None,
                file: None,
            }),
            cleanup_started: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Write a chunk of data.
    pub async fn write(&self, data: impl AsRef<[u8]>) -> MicrosandboxResult<()> {
        let result = self.write_owned(data.as_ref().to_vec()).await;
        if result.is_err() {
            self.schedule_cleanup();
        }
        result
    }

    pub(super) fn retain_file(&mut self, file: Arc<super::fs_handle::FsHandleState>) {
        self.retention
            .get_mut()
            .unwrap_or_else(|error| error.into_inner())
            .file = Some(file);
    }

    fn schedule_cleanup(&self) {
        if self
            .cleanup_started
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            return;
        }
        let mut retention = self
            .retention
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        spawn_fs_cleanup(
            None,
            self.id,
            self.client.clone(),
            self.close_handle,
            self.bulk_active,
            retention.runtime.take(),
            retention.file.take(),
        );
    }

    /// Write an already-owned chunk without cloning it at the SDK stream boundary.
    async fn write_owned(&self, data: Vec<u8>) -> MicrosandboxResult<()> {
        if self
            .cleanup_started
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(MicrosandboxError::SandboxFsOps(
                "filesystem write stream failed or closed".into(),
            ));
        }
        let mut protocol = self.protocol.lock().await;
        if self
            .cleanup_started
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(MicrosandboxError::SandboxFsOps(
                "filesystem write stream failed or closed".into(),
            ));
        }
        let protocol = protocol.as_mut().ok_or_else(|| {
            MicrosandboxError::SandboxFsOps("filesystem write stream is already closed".into())
        })?;
        match protocol {
            FsWriteProtocol::Legacy { .. } => {
                // Keep generation-6 writes below the bounded CBOR frame limit even when a
                // streaming caller supplies a much larger chunk.
                for chunk in data.chunks(FS_CHUNK_SIZE) {
                    let fs_data = FsData {
                        data: chunk.to_vec(),
                    };
                    self.client
                        .send(self.id, MessageType::FsData, &fs_data)
                        .await?;
                }
                Ok(())
            }
            FsWriteProtocol::Bulk { rx, sender } => {
                let mut remaining = Bytes::from(data);
                while !remaining.is_empty() {
                    while sender.available_credit() == 0 {
                        apply_next_fs_write_credit(rx, sender).await?;
                    }

                    let chunk_len = remaining
                        .len()
                        .min(sender.max_record_payload() as usize)
                        .min(sender.available_credit() as usize);
                    let payload = remaining.split_to(chunk_len);
                    let offset = sender.admit(chunk_len).map_err(|error| {
                        MicrosandboxError::SandboxFsOps(format!(
                            "admit filesystem bulk write: {error}"
                        ))
                    })?;
                    self.client
                        .send_bulk(BulkRecord {
                            id: self.id,
                            kind: BulkKind::Filesystem,
                            flow: BulkFlow::HostToGuest,
                            offset,
                            payload,
                        })
                        .await?;
                }
                Ok(())
            }
        }
    }

    /// Close the write stream (sends EOF) and wait for confirmation.
    ///
    /// This must be called to finalize the write operation. Returns an
    /// error if the guest reports a write failure.
    pub async fn close(mut self) -> MicrosandboxResult<()> {
        // Failure already handed this stream's handle to cleanup. Sending EOF
        // or closing it again could act on a numeric ID reused by the agent.
        if self
            .cleanup_started
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(MicrosandboxError::SandboxFsOps(
                "filesystem write stream failed or closed".into(),
            ));
        }
        let protocol = self.protocol.get_mut().take().ok_or_else(|| {
            MicrosandboxError::SandboxFsOps("filesystem write stream is already closed".into())
        })?;
        let result = match protocol {
            FsWriteProtocol::Legacy { mut rx } => {
                let eof = FsData { data: Vec::new() };
                self.client.send(self.id, MessageType::FsData, &eof).await?;
                wait_for_ok_frame_response(&mut rx).await
            }
            FsWriteProtocol::Bulk { mut rx, mut sender } => {
                let finish = sender.finish().map_err(|error| {
                    MicrosandboxError::SandboxFsOps(format!(
                        "finish filesystem bulk write: {error}"
                    ))
                })?;
                self.client
                    .send(self.id, MessageType::BulkFinish, &finish)
                    .await?;
                wait_for_ok_frame_response(&mut rx).await
            }
        };
        let owned_handle = self.close_handle.is_some();
        let close_result = if let Some(handle) = self.close_handle.take() {
            agent::close_handle(&self.client, handle).await
        } else {
            Ok(())
        };
        self.finished = true;
        self.bulk_active = false;
        result?;
        close_result?;
        if owned_handle {
            self.client.finish();
        }
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl<T: Context + ?Sized> FsAgentSource for T {
    fn fs_agent<'a>(&'a self, name: &'a str) -> BoxFuture<'a, MicrosandboxResult<AgentConnection>> {
        Box::pin(async move {
            self.dial_agent(name, AGENT_CONNECT_TIMEOUT)
                .await
                .map(AgentConnection::fresh)
        })
    }
}

impl FsOperation {
    fn uses_direct_agent(&self) -> bool {
        self.connection
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }
}

impl FsAgentSource for FsOperation {
    fn retained_runtime(&self) -> Option<Arc<RuntimeSession>> {
        self.runtime.clone()
    }

    fn fs_agent<'a>(&'a self, name: &'a str) -> BoxFuture<'a, MicrosandboxResult<AgentConnection>> {
        Box::pin(async move {
            if let Some(connection) = self
                .connection
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                return Ok(connection);
            }
            self.backend.as_ref().fs_agent(name).await
        })
    }
}

impl Drop for FsReadStream {
    fn drop(&mut self) {
        if !self.finished {
            self.schedule_cleanup();
        }
    }
}

impl Drop for FsWriteSink {
    fn drop(&mut self) {
        if !self.finished {
            self.schedule_cleanup();
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(super) fn require_fs_metadata_support(
    client: &AgentConnection,
    operation: Operation,
    feature: &str,
) -> MicrosandboxResult<()> {
    if client.negotiated_version() < FS_METADATA_GENERATION {
        return Err(MicrosandboxError::unsupported(
            operation,
            UnsupportedReason::NotAvailable(format!(
                "{feature} requires guest protocol generation {FS_METADATA_GENERATION}. Upgrade the runtime and restart the sandbox"
            )),
        ));
    }

    Ok(())
}

async fn run_fs_cleanup(
    id: u32,
    client: Arc<AgentConnection>,
    close_handle: Option<AgentFsHandle>,
    bulk: bool,
    runtime: Option<Arc<RuntimeSession>>,
    file: Option<Arc<super::fs_handle::FsHandleState>>,
) -> MicrosandboxResult<()> {
    let _retained = (runtime, file);
    let mut error = None;
    if bulk {
        let cancel = BulkCancel {
            kind: BulkKind::Filesystem,
            reason: BulkCancelReason::CallerCancelled,
            message: "host filesystem stream ended before completion".into(),
        };
        if let Err(cancel_error) = client.cancel_bulk(id, &cancel).await {
            error = Some(MicrosandboxError::from(cancel_error));
        }
    }
    if let Some(handle) = close_handle
        && let Err(close_error) = agent::close_handle(&client, handle).await
    {
        error.get_or_insert(close_error);
    }
    // Closing the handle does not mean the stream reached its terminal reply.
    // Let an unfinished pooled connection close so the guest can clean up.
    error.map_or(Ok(()), Err)
}

async fn close_fs_read_cleanup(
    id: u32,
    client: Arc<AgentConnection>,
    close_handle: Option<AgentFsHandle>,
    bulk: bool,
    runtime: Option<Arc<RuntimeSession>>,
    file: Option<Arc<super::fs_handle::FsHandleState>>,
) -> MicrosandboxResult<()> {
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        run_fs_cleanup(id, client, close_handle, bulk, runtime, file),
    )
    .await
    .map_err(|_| {
        MicrosandboxError::SandboxFsOps("filesystem read stream cleanup timed out".into())
    })?
}

fn spawn_fs_cleanup(
    executor: Option<tokio::runtime::Handle>,
    id: u32,
    client: Arc<AgentConnection>,
    close_handle: Option<AgentFsHandle>,
    bulk: bool,
    runtime: Option<Arc<RuntimeSession>>,
    file: Option<Arc<super::fs_handle::FsHandleState>>,
) {
    let Some(executor) = executor.or_else(|| tokio::runtime::Handle::try_current().ok()) else {
        return;
    };
    executor.spawn(async move {
        // Destructor/error cleanup is bounded; it must not pin a run forever
        // after the consumer has gone away or the transport has failed.
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            run_fs_cleanup(id, client, close_handle, bulk, runtime, file),
        )
        .await;
    });
}

/// Parse a kind string from the wire protocol into an `FsEntryKind`.
fn parse_kind(s: &str) -> FsEntryKind {
    match s {
        "file" => FsEntryKind::File,
        "dir" => FsEntryKind::Directory,
        "symlink" => FsEntryKind::Symlink,
        _ => FsEntryKind::Other,
    }
}

/// Parse an optional Unix timestamp into a `DateTime<Utc>`.
fn parse_time(ts: Option<i64>) -> Option<chrono::DateTime<chrono::Utc>> {
    ts.map(|t| chrono::DateTime::from_timestamp(t, 0).unwrap_or_default())
}

/// Parse an `FsEntryInfo` into an `FsEntry`.
fn entry_info_to_fs_entry(info: FsEntryInfo) -> FsEntry {
    FsEntry {
        kind: parse_kind(&info.kind),
        accessed: parse_time(info.atime),
        modified: parse_time(info.mtime.or(info.modified)),
        path: info.path,
        size: info.size,
        mode: info.mode,
        uid: info.uid,
        gid: info.gid,
    }
}

/// Convert an `FsEntryInfo` to `FsMetadata`.
fn entry_info_to_metadata(info: &FsEntryInfo) -> FsMetadata {
    FsMetadata {
        kind: parse_kind(&info.kind),
        accessed: parse_time(info.atime),
        modified: parse_time(info.mtime.or(info.modified)),
        created: None,
        size: info.size,
        mode: info.mode,
        uid: info.uid,
        gid: info.gid,
        readonly: info.mode & 0o200 == 0,
    }
}

/// Check the envelope before decoding: a paused runtime rejects new work with
/// `core.error`, which has no filesystem `ok` field. Do not hide that diagnostic
/// behind a CBOR decoding error (or silently discard it on a stream).
fn filesystem_response(msg: Message) -> MicrosandboxResult<FsResponse> {
    if msg.t != MessageType::FsResponse {
        return Err(super::unexpected_agent_response(
            "filesystem operation",
            &msg,
        ));
    }
    Ok(msg.payload()?)
}

/// Deserialize and check a simple ok/error `FsResponse`.
fn check_response(msg: Message) -> MicrosandboxResult<()> {
    let resp = filesystem_response(msg)?;
    if resp.ok {
        Ok(())
    } else {
        Err(MicrosandboxError::SandboxFsOps(
            resp.error.unwrap_or_else(|| "unknown error".into()),
        ))
    }
}

/// Wait for and check a terminal `FsResponse` from a subscription channel.
async fn wait_for_ok_frame_response(rx: &mut mpsc::Receiver<AgentFrame>) -> MicrosandboxResult<()> {
    while let Some(frame) = rx.recv().await {
        match frame {
            AgentFrame::Control(message)
                if matches!(message.t, MessageType::FsResponse | MessageType::CoreError) =>
            {
                return check_response(message);
            }
            AgentFrame::Control(message) if message.t == MessageType::BulkCancel => {
                let cancel: BulkCancel = message.payload()?;
                return Err(MicrosandboxError::SandboxFsOps(format!(
                    "filesystem bulk transfer cancelled: {}",
                    cancel.message
                )));
            }
            AgentFrame::Control(_) => {}
            AgentFrame::Bulk(_) => {
                return Err(MicrosandboxError::SandboxFsOps(
                    "unexpected raw bulk data on a filesystem write".into(),
                ));
            }
        }
    }
    Err(MicrosandboxError::SandboxFsOps(
        "channel closed before response".into(),
    ))
}

async fn apply_next_fs_write_credit(
    rx: &mut mpsc::Receiver<AgentFrame>,
    sender: &mut BulkSendState,
) -> MicrosandboxResult<()> {
    while let Some(frame) = rx.recv().await {
        match frame {
            AgentFrame::Control(message) if message.t == MessageType::BulkCredit => {
                let credit: BulkCredit = message.payload()?;
                sender.apply_credit(credit).map_err(|error| {
                    MicrosandboxError::SandboxFsOps(format!(
                        "invalid filesystem bulk credit: {error}"
                    ))
                })?;
                return Ok(());
            }
            AgentFrame::Control(message) if message.t == MessageType::BulkCancel => {
                let cancel: BulkCancel = message.payload()?;
                return Err(MicrosandboxError::SandboxFsOps(format!(
                    "filesystem bulk transfer cancelled: {}",
                    cancel.message
                )));
            }
            AgentFrame::Control(message)
                if matches!(message.t, MessageType::FsResponse | MessageType::CoreError) =>
            {
                check_response(message)?;
                return Err(MicrosandboxError::SandboxFsOps(
                    "filesystem write completed before its finish marker".into(),
                ));
            }
            AgentFrame::Control(_) => {}
            AgentFrame::Bulk(_) => {
                return Err(MicrosandboxError::SandboxFsOps(
                    "unexpected raw bulk data on a filesystem write".into(),
                ));
            }
        }
    }
    Err(MicrosandboxError::SandboxFsOps(
        "filesystem write closed while waiting for credit".into(),
    ))
}

async fn receive_fs_bulk_acceptance(
    rx: &mut mpsc::Receiver<AgentFrame>,
    offer: BulkOffer,
    flows: u8,
) -> MicrosandboxResult<BulkAccepted> {
    while let Some(frame) = rx.recv().await {
        match frame {
            AgentFrame::Control(message) if message.t == MessageType::BulkAccepted => {
                let accepted: BulkAccepted = message.payload()?;
                return accepted
                    .validate_against(offer, BulkKind::Filesystem, flows)
                    .map_err(|error| {
                        MicrosandboxError::SandboxFsOps(format!(
                            "invalid filesystem bulk acceptance: {error}"
                        ))
                    });
            }
            AgentFrame::Control(message)
                if matches!(message.t, MessageType::FsResponse | MessageType::CoreError) =>
            {
                // Host-side pause rejection can arrive before the guest accepts bulk mode.
                // Keep that terminal diagnostic instead of waiting for a closed correlation.
                check_response(message)?;
                return Err(MicrosandboxError::SandboxFsOps(
                    "filesystem stream completed before bulk acceptance".into(),
                ));
            }
            AgentFrame::Control(message) if message.t == MessageType::BulkCancel => {
                let cancel: BulkCancel = message.payload()?;
                return Err(MicrosandboxError::SandboxFsOps(format!(
                    "filesystem bulk negotiation cancelled: {}",
                    cancel.message
                )));
            }
            AgentFrame::Control(_) => {}
            AgentFrame::Bulk(_) => {
                return Err(MicrosandboxError::SandboxFsOps(
                    "filesystem bulk data arrived before acceptance".into(),
                ));
            }
        }
    }
    Err(MicrosandboxError::SandboxFsOps(
        "filesystem stream closed before bulk acceptance".into(),
    ))
}

fn read_only_open_options() -> FsOpenOptions {
    FsOpenOptions {
        read: true,
        ..Default::default()
    }
}

fn write_open_options() -> FsOpenOptions {
    FsOpenOptions {
        write: true,
        create: true,
        truncate: true,
        ..Default::default()
    }
}

/// Keep raw bulk unless an exact owned payload is small enough that its lifecycle cannot amortize.
fn should_offer_fs_write_bulk(
    bulk_supported: bool,
    exact_owned_payload: bool,
    transfer_len_hint: Option<u64>,
) -> bool {
    bulk_supported
        && (!exact_owned_payload || transfer_len_hint.is_none_or(|len| len > FS_INLINE_WRITE_MAX))
}

//--------------------------------------------------------------------------------------------------
// Module: agent (backend-agnostic ops driven over an agent connection)
//--------------------------------------------------------------------------------------------------

pub(crate) mod agent {
    //! Guest-FS ops keyed by `(sandbox_name, path)`.
    //!
    //! Each function opens a fresh agent connection through the backend's
    //! [`DialAgent`] impl (a relay socket locally, the agent WebSocket route
    //! on cloud). The per-call overhead is small relative to the cross-VM
    //! I/O these calls drive and keeps the trait dispatch path stateless.
    //!
    //! A request answered by a single response goes through [`request_once`]
    //! instead. On cloud it still has a connection to itself, but the context
    //! may hand it one kept open after an earlier call and keep it again
    //! afterwards.

    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use bytes::Bytes;
    use microsandbox_protocol::{
        bulk::{
            BULK_FLOW_MASK_GUEST_TO_HOST, BULK_FLOW_MASK_HOST_TO_GUEST, BulkFlow, BulkKind,
            BulkOffer, BulkReceiveState, BulkSendState, DEFAULT_BULK_WINDOW,
            DEFAULT_FILESYSTEM_BULK_WINDOW,
        },
        fs::{
            FS_CHUNK_SIZE, FS_INLINE_MAX_BYTES, FsOp, FsOpenOptions, FsReadFileRequest, FsRequest,
            FsResponseData, FsSetAttrs, FsWriteFileRequest,
        },
        message::MessageType,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use crate::{
        MicrosandboxError, MicrosandboxResult,
        agent::{AGENT_CONNECT_TIMEOUT, AgentClient, AgentConnection},
        context::Context,
        error::Operation,
    };

    use super::{
        AgentFsHandle, FsAgentSource, FsEntry, FsMetadata, FsReadStream, FsWriteSink,
        check_response, entry_info_to_fs_entry, entry_info_to_metadata, filesystem_response,
        receive_fs_bulk_acceptance, should_offer_fs_write_bulk,
    };

    /// Open a fresh agent connection for the named sandbox.
    pub(crate) async fn connect_agent(
        backend: &dyn Context,
        name: &str,
    ) -> MicrosandboxResult<AgentClient> {
        connect_agent_with_timeout(backend, name, AGENT_CONNECT_TIMEOUT).await
    }

    pub(crate) async fn connect_agent_with_timeout(
        backend: &dyn Context,
        name: &str,
        timeout: std::time::Duration,
    ) -> MicrosandboxResult<AgentClient> {
        backend.dial_agent(name, timeout).await
    }

    pub(crate) async fn open_file(
        client: &AgentClient,
        path: &str,
        options: FsOpenOptions,
    ) -> MicrosandboxResult<AgentFsHandle> {
        let req = FsRequest {
            op: FsOp::OpenFile {
                path: path.to_string(),
                options,
            },
            bulk: None,
        };
        let resp_msg = client.request(MessageType::FsRequest, &req).await?;
        let resp = filesystem_response(resp_msg)?;
        if !resp.ok {
            return Err(MicrosandboxError::SandboxFsOps(
                resp.error.unwrap_or_else(|| "unknown error".into()),
            ));
        }
        match resp.data {
            Some(FsResponseData::Handle(handle)) => Ok(handle),
            _ => Err(MicrosandboxError::SandboxFsOps(
                "unexpected response data for open".into(),
            )),
        }
    }

    pub(crate) async fn open_dir(
        client: &AgentClient,
        path: &str,
    ) -> MicrosandboxResult<AgentFsHandle> {
        let req = FsRequest {
            op: FsOp::OpenDir {
                path: path.to_string(),
            },
            bulk: None,
        };
        let resp_msg = client.request(MessageType::FsRequest, &req).await?;
        let resp = filesystem_response(resp_msg)?;
        if !resp.ok {
            return Err(MicrosandboxError::SandboxFsOps(
                resp.error.unwrap_or_else(|| "unknown error".into()),
            ));
        }
        match resp.data {
            Some(FsResponseData::Handle(handle)) => Ok(handle),
            _ => Err(MicrosandboxError::SandboxFsOps(
                "unexpected response data for open directory".into(),
            )),
        }
    }

    pub(crate) async fn close_handle(
        client: &AgentClient,
        handle: AgentFsHandle,
    ) -> MicrosandboxResult<()> {
        let req = FsRequest {
            op: FsOp::CloseHandle { handle },
            bulk: None,
        };
        let resp_msg = client.request(MessageType::FsRequest, &req).await?;
        check_response(resp_msg)
    }

    pub(crate) async fn read_handle_on(
        client: Arc<AgentConnection>,
        handle: AgentFsHandle,
        offset: u64,
        len: Option<u64>,
    ) -> MicrosandboxResult<Bytes> {
        read_handle_stream_on(client, handle, offset, len, None)
            .await?
            .collect()
            .await
    }

    #[cfg(feature = "ssh")]
    pub(crate) async fn read_handle_stream(
        client: Arc<AgentClient>,
        handle: AgentFsHandle,
        offset: u64,
        len: Option<u64>,
        close_handle: Option<AgentFsHandle>,
    ) -> MicrosandboxResult<FsReadStream> {
        read_handle_stream_on(
            Arc::new(AgentConnection::shared(client)),
            handle,
            offset,
            len,
            close_handle,
        )
        .await
    }

    pub(super) fn resolve_filesystem_bulk_read_window(advertised: Option<u64>) -> u64 {
        advertised.map_or(DEFAULT_BULK_WINDOW, |window| {
            window.clamp(DEFAULT_BULK_WINDOW, DEFAULT_FILESYSTEM_BULK_WINDOW)
        })
    }

    fn filesystem_bulk_read_window(client: &AgentClient) -> u64 {
        let advertised = client
            .ready()
            .ok()
            .and_then(|ready| ready.fs_stream_buffer_bytes);
        resolve_filesystem_bulk_read_window(advertised)
    }

    /// Cancels an in-flight bulk stream setup and closes any transferred handle in
    /// order (`BulkCancel` before `CloseHandle`) if the caller drops or times out
    /// before `FsReadStream`/`FsWriteSink` takes ownership.
    struct PendingFsStreamGuard {
        id: Option<u32>,
        client: Option<Arc<AgentConnection>>,
        close_handle: Option<AgentFsHandle>,
        bulk: bool,
    }

    impl PendingFsStreamGuard {
        fn new(client: Arc<AgentConnection>, close_handle: Option<AgentFsHandle>) -> Self {
            Self {
                id: None,
                client: Some(client),
                close_handle,
                bulk: false,
            }
        }

        fn set_stream(&mut self, id: u32, bulk: bool) {
            self.id = Some(id);
            self.bulk = bulk;
        }

        fn disarm(mut self) {
            self.client = None;
            self.close_handle = None;
            self.bulk = false;
        }
    }

    impl Drop for PendingFsStreamGuard {
        fn drop(&mut self) {
            let bulk = self.bulk && self.id.is_some();
            if !bulk && self.close_handle.is_none() {
                return;
            }
            if let Some(client) = self.client.take() {
                super::spawn_fs_cleanup(
                    None,
                    self.id.unwrap_or(0),
                    client,
                    self.close_handle.take(),
                    bulk,
                    None,
                    None,
                );
            }
        }
    }

    pub(crate) async fn read_handle_stream_on(
        client: Arc<AgentConnection>,
        handle: AgentFsHandle,
        offset: u64,
        len: Option<u64>,
        close_handle: Option<AgentFsHandle>,
    ) -> MicrosandboxResult<FsReadStream> {
        let mut guard = PendingFsStreamGuard::new(client.clone(), close_handle);
        let req = FsRequest {
            op: FsOp::Read {
                handle,
                offset,
                len,
            },
            bulk: client.supports(MessageType::BulkAccepted).then(|| {
                BulkOffer::filesystem_read_with_window(filesystem_bulk_read_window(&client))
            }),
        };
        let (id, mut rx) = client.stream_frames(MessageType::FsRequest, &req).await?;
        guard.set_stream(id, req.bulk.is_some());
        let bulk = match req.bulk {
            Some(offer) => {
                let accepted =
                    receive_fs_bulk_acceptance(&mut rx, offer, BULK_FLOW_MASK_GUEST_TO_HOST)
                        .await?;
                Some(
                    BulkReceiveState::new(
                        BulkKind::Filesystem,
                        BulkFlow::GuestToHost,
                        accepted.max_record_payload,
                        accepted.guest_to_host_credit_limit,
                        offer.guest_to_host_credit_limit,
                    )
                    .map_err(|error| {
                        MicrosandboxError::SandboxFsOps(format!(
                            "create filesystem bulk read state: {error}"
                        ))
                    })?,
                )
            }
            None => None,
        };
        guard.disarm();

        // The stream must retain the same relay client while the handle is in
        // use; agentd rejects handle operations from a different client range.
        Ok(FsReadStream::with_connection_and_close(
            id,
            rx,
            client,
            close_handle,
            bulk,
        ))
    }

    pub(crate) async fn write_handle_on(
        client: Arc<AgentConnection>,
        handle: AgentFsHandle,
        offset: u64,
        data: &[u8],
    ) -> MicrosandboxResult<()> {
        let sink =
            write_handle_stream_on(client, handle, offset, Some(data.len() as u64), None, true)
                .await?;
        for chunk in data.chunks(FS_CHUNK_SIZE) {
            sink.write(chunk).await?;
        }
        sink.close().await
    }

    #[cfg(feature = "ssh")]
    pub(crate) async fn write_handle_stream(
        client: Arc<AgentClient>,
        handle: AgentFsHandle,
        offset: u64,
        len: Option<u64>,
        close_handle: Option<AgentFsHandle>,
        exact_owned_payload: bool,
    ) -> MicrosandboxResult<FsWriteSink> {
        write_handle_stream_on(
            Arc::new(AgentConnection::shared(client)),
            handle,
            offset,
            len,
            close_handle,
            exact_owned_payload,
        )
        .await
    }

    pub(crate) async fn write_handle_stream_on(
        client: Arc<AgentConnection>,
        handle: AgentFsHandle,
        offset: u64,
        len: Option<u64>,
        close_handle: Option<AgentFsHandle>,
        exact_owned_payload: bool,
    ) -> MicrosandboxResult<FsWriteSink> {
        let mut guard = PendingFsStreamGuard::new(client.clone(), close_handle);
        let req = FsRequest {
            op: FsOp::Write {
                handle,
                offset,
                len,
            },
            bulk: should_offer_fs_write_bulk(
                client.supports(MessageType::BulkAccepted),
                exact_owned_payload,
                len,
            )
            .then(BulkOffer::filesystem_write),
        };
        let (id, mut rx) = client.stream_frames(MessageType::FsRequest, &req).await?;
        guard.set_stream(id, req.bulk.is_some());
        let bulk = match req.bulk {
            Some(offer) => {
                let accepted =
                    receive_fs_bulk_acceptance(&mut rx, offer, BULK_FLOW_MASK_HOST_TO_GUEST)
                        .await?;
                Some(
                    BulkSendState::new(
                        BulkKind::Filesystem,
                        BulkFlow::HostToGuest,
                        accepted.max_record_payload,
                        accepted.host_to_guest_credit_limit,
                    )
                    .map_err(|error| {
                        MicrosandboxError::SandboxFsOps(format!(
                            "create filesystem bulk write state: {error}"
                        ))
                    })?,
                )
            }
            None => None,
        };
        guard.disarm();
        Ok(FsWriteSink::new(id, client, rx, close_handle, bulk))
    }

    pub(crate) async fn read_dir_handle(
        client: &AgentClient,
        handle: AgentFsHandle,
        limit: Option<u32>,
    ) -> MicrosandboxResult<Vec<FsEntry>> {
        let req = FsRequest {
            op: FsOp::ReadDir { handle, limit },
            bulk: None,
        };
        let resp_msg = client.request(MessageType::FsRequest, &req).await?;
        let resp = filesystem_response(resp_msg)?;

        if !resp.ok {
            return Err(MicrosandboxError::SandboxFsOps(
                resp.error.unwrap_or_else(|| "unknown error".into()),
            ));
        }

        match resp.data {
            Some(FsResponseData::List(entries)) => {
                Ok(entries.into_iter().map(entry_info_to_fs_entry).collect())
            }
            _ => Ok(Vec::new()),
        }
    }

    pub(crate) async fn stat_handle(
        client: &AgentClient,
        handle: AgentFsHandle,
    ) -> MicrosandboxResult<FsMetadata> {
        let req = FsRequest {
            op: FsOp::FStat { handle },
            bulk: None,
        };
        let resp_msg = client.request(MessageType::FsRequest, &req).await?;
        let resp = filesystem_response(resp_msg)?;

        if !resp.ok {
            return Err(MicrosandboxError::SandboxFsOps(
                resp.error.unwrap_or_else(|| "unknown error".into()),
            ));
        }

        match resp.data {
            Some(FsResponseData::Stat(info)) => Ok(entry_info_to_metadata(&info)),
            _ => Err(MicrosandboxError::SandboxFsOps(
                "unexpected response data for stat handle".into(),
            )),
        }
    }

    pub(crate) async fn set_stat_handle(
        client: &AgentClient,
        handle: AgentFsHandle,
        attrs: FsSetAttrs,
    ) -> MicrosandboxResult<()> {
        let req = FsRequest {
            op: FsOp::FSetStat { handle, attrs },
            bulk: None,
        };
        let resp_msg = client.request(MessageType::FsRequest, &req).await?;
        check_response(resp_msg)
    }

    fn inline_fs_max_bytes(client: &AgentClient, message_type: MessageType) -> Option<usize> {
        if !client.supports(message_type) {
            return None;
        }
        let advertised = client.ready().ok()?.fs_inline_max_bytes?;
        let capped = (advertised as usize).min(FS_INLINE_MAX_BYTES);
        (capped > 0).then_some(capped)
    }

    pub(crate) async fn read(
        backend: &(impl FsAgentSource + ?Sized),
        name: &str,
        path: &str,
    ) -> MicrosandboxResult<Bytes> {
        let client = Arc::new(backend.fs_agent(name).await?);
        if let Some(max_bytes) = inline_fs_max_bytes(&client, MessageType::FsReadFile) {
            let req = FsReadFileRequest {
                path: path.to_owned(),
                max_bytes: max_bytes as u64,
            };
            let resp_msg = client.request(MessageType::FsReadFile, &req).await?;
            let resp = filesystem_response(resp_msg)?;
            if !resp.ok {
                client.finish();
                return Err(MicrosandboxError::SandboxFsOps(
                    resp.error.unwrap_or_else(|| "unknown error".into()),
                ));
            }
            match resp.data {
                Some(FsResponseData::Data(data)) if data.len() <= max_bytes => {
                    client.finish();
                    return Ok(Bytes::from(data));
                }
                Some(FsResponseData::Data(_)) => {
                    return Err(MicrosandboxError::SandboxFsOps(
                        "inline read response exceeded requested max_bytes".into(),
                    ));
                }
                Some(FsResponseData::TooLarge { .. }) => {}
                _ => {
                    return Err(MicrosandboxError::SandboxFsOps(
                        "unexpected response data for read_file".into(),
                    ));
                }
            }
        }
        read_stream_on(client, path, backend.retained_runtime())
            .await?
            .collect()
            .await
    }

    pub(crate) async fn read_stream(
        backend: &(impl FsAgentSource + ?Sized),
        name: &str,
        path: &str,
    ) -> MicrosandboxResult<FsReadStream> {
        let client = Arc::new(backend.fs_agent(name).await?);
        read_stream_on(client, path, backend.retained_runtime()).await
    }

    async fn read_stream_on(
        client: Arc<AgentConnection>,
        path: &str,
        runtime: Option<Arc<super::RuntimeSession>>,
    ) -> MicrosandboxResult<FsReadStream> {
        let guard = super::FsHandle::open(
            client.clone(),
            path.to_owned(),
            Some(super::read_only_open_options()),
            runtime.clone(),
        )
        .await?;
        let handle = guard.raw();
        // Transfer close ownership into `read_handle_stream_on` so cancellation or
        // setup errors always send `BulkCancel` before `CloseHandle` in one task.
        guard.transfer_close();
        let mut stream = read_handle_stream_on(client, handle, 0, None, Some(handle)).await?;
        stream.runtime = runtime;
        Ok(stream)
    }

    pub(crate) async fn write(
        backend: &(impl FsAgentSource + ?Sized),
        name: &str,
        path: &str,
        data: Vec<u8>,
    ) -> MicrosandboxResult<()> {
        let client = Arc::new(backend.fs_agent(name).await?);
        if let Some(max_bytes) = inline_fs_max_bytes(&client, MessageType::FsWriteFile)
            && data.len() <= max_bytes
        {
            let req = FsWriteFileRequest {
                path: path.to_owned(),
                data,
            };
            let resp_msg = client.request(MessageType::FsWriteFile, &req).await?;
            let resp = filesystem_response(resp_msg)?;
            if !resp.ok {
                client.finish();
                return Err(MicrosandboxError::SandboxFsOps(
                    resp.error.unwrap_or_else(|| "unknown error".into()),
                ));
            }
            if resp.data.is_some() {
                return Err(MicrosandboxError::SandboxFsOps(
                    "unexpected response data for write_file".into(),
                ));
            }
            client.finish();
            return Ok(());
        }
        let sink = open_write_stream_on(
            client,
            path,
            Some(data.len() as u64),
            true,
            backend.retained_runtime(),
        )
        .await?;
        for chunk in data.chunks(FS_CHUNK_SIZE) {
            sink.write(chunk).await?;
        }
        sink.close().await
    }

    pub(crate) async fn write_stream(
        backend: &(impl FsAgentSource + ?Sized),
        name: &str,
        path: &str,
    ) -> MicrosandboxResult<FsWriteSink> {
        let client = Arc::new(backend.fs_agent(name).await?);
        open_write_stream_on(client, path, None, false, backend.retained_runtime()).await
    }

    async fn open_write_stream_on(
        client: Arc<AgentConnection>,
        path: &str,
        len: Option<u64>,
        prefer_inline: bool,
        runtime: Option<Arc<super::RuntimeSession>>,
    ) -> MicrosandboxResult<FsWriteSink> {
        let guard = super::FsHandle::open(
            client.clone(),
            path.to_owned(),
            Some(super::write_open_options()),
            runtime.clone(),
        )
        .await?;
        let handle = guard.raw();
        // Transfer close ownership into `write_handle_stream_on` so cancellation or
        // setup errors always send `BulkCancel` before `CloseHandle` in one task.
        guard.transfer_close();
        let mut sink =
            write_handle_stream_on(client, handle, 0, len, Some(handle), prefer_inline).await?;
        sink.retention
            .get_mut()
            .unwrap_or_else(|error| error.into_inner())
            .runtime = runtime;
        Ok(sink)
    }

    pub(crate) async fn list(
        backend: &(impl FsAgentSource + ?Sized),
        name: &str,
        path: &str,
    ) -> MicrosandboxResult<Vec<FsEntry>> {
        let req = FsRequest {
            op: FsOp::List {
                path: path.to_string(),
            },
            bulk: None,
        };
        let client = backend.fs_agent(name).await?;
        let resp_msg = client.request_once(MessageType::FsRequest, &req).await?;
        let resp = filesystem_response(resp_msg)?;

        if !resp.ok {
            return Err(MicrosandboxError::SandboxFsOps(
                resp.error.unwrap_or_else(|| "unknown error".into()),
            ));
        }

        match resp.data {
            Some(FsResponseData::List(entries)) => {
                Ok(entries.into_iter().map(entry_info_to_fs_entry).collect())
            }
            _ => Ok(Vec::new()),
        }
    }

    pub(crate) async fn mkdir(
        backend: &(impl FsAgentSource + ?Sized),
        name: &str,
        path: &str,
    ) -> MicrosandboxResult<()> {
        let req = FsRequest {
            op: FsOp::Mkdir {
                path: path.to_string(),
                mode: None,
                user: None,
            },
            bulk: None,
        };
        let client = backend.fs_agent(name).await?;
        let resp_msg = client.request_once(MessageType::FsRequest, &req).await?;
        check_response(resp_msg)
    }

    pub(crate) async fn remove(
        backend: &(impl FsAgentSource + ?Sized),
        name: &str,
        path: &str,
        recursive: bool,
    ) -> MicrosandboxResult<()> {
        if recursive {
            return remove_dir(backend, name, path, true).await;
        }

        let req = FsRequest {
            op: FsOp::Remove {
                path: path.to_string(),
            },
            bulk: None,
        };
        let client = backend.fs_agent(name).await?;
        let resp_msg = client.request_once(MessageType::FsRequest, &req).await?;
        check_response(resp_msg)
    }

    pub(crate) async fn remove_dir(
        backend: &(impl FsAgentSource + ?Sized),
        name: &str,
        path: &str,
        recursive: bool,
    ) -> MicrosandboxResult<()> {
        let req = FsRequest {
            op: FsOp::RemoveDir {
                path: path.to_string(),
                recursive,
            },
            bulk: None,
        };
        let client = backend.fs_agent(name).await?;
        let resp_msg = client.request_once(MessageType::FsRequest, &req).await?;
        check_response(resp_msg)
    }

    pub(crate) async fn copy(
        backend: &(impl FsAgentSource + ?Sized),
        name: &str,
        from: &str,
        to: &str,
    ) -> MicrosandboxResult<()> {
        let req = FsRequest {
            op: FsOp::Copy {
                src: from.to_string(),
                dst: to.to_string(),
            },
            bulk: None,
        };
        let client = backend.fs_agent(name).await?;
        let resp_msg = client.request_once(MessageType::FsRequest, &req).await?;
        check_response(resp_msg)
    }

    pub(crate) async fn rename(
        backend: &(impl FsAgentSource + ?Sized),
        name: &str,
        from: &str,
        to: &str,
    ) -> MicrosandboxResult<()> {
        let req = FsRequest {
            op: FsOp::Rename {
                src: from.to_string(),
                dst: to.to_string(),
            },
            bulk: None,
        };
        let client = backend.fs_agent(name).await?;
        let resp_msg = client.request_once(MessageType::FsRequest, &req).await?;
        check_response(resp_msg)
    }

    pub(crate) async fn stat(
        backend: &(impl FsAgentSource + ?Sized),
        name: &str,
        path: &str,
    ) -> MicrosandboxResult<FsMetadata> {
        stat_with_follow(backend, name, path, true).await
    }

    pub(crate) async fn stat_answer(
        backend: &(impl FsAgentSource + ?Sized),
        name: &str,
        path: &str,
    ) -> MicrosandboxResult<Result<FsMetadata, String>> {
        stat_with_follow_answer(backend, name, path, true).await
    }

    pub(crate) async fn stat_with_follow(
        backend: &(impl FsAgentSource + ?Sized),
        name: &str,
        path: &str,
        follow_symlink: bool,
    ) -> MicrosandboxResult<FsMetadata> {
        match stat_with_follow_answer(backend, name, path, follow_symlink).await? {
            Ok(metadata) => Ok(metadata),
            Err(message) => Err(MicrosandboxError::SandboxFsOps(message)),
        }
    }

    async fn stat_with_follow_answer(
        backend: &(impl FsAgentSource + ?Sized),
        name: &str,
        path: &str,
        follow_symlink: bool,
    ) -> MicrosandboxResult<Result<FsMetadata, String>> {
        let req = FsRequest {
            op: FsOp::Stat {
                path: path.to_string(),
                follow_symlink,
            },
            bulk: None,
        };
        let client = backend.fs_agent(name).await?;
        let resp_msg = client.request_once(MessageType::FsRequest, &req).await?;
        let resp = filesystem_response(resp_msg)?;

        if !resp.ok {
            return Ok(Err(resp.error.unwrap_or_else(|| "unknown error".into())));
        }

        match resp.data {
            Some(FsResponseData::Stat(info)) => Ok(Ok(entry_info_to_metadata(&info))),
            _ => Err(MicrosandboxError::SandboxFsOps(
                "unexpected response data for stat".into(),
            )),
        }
    }

    pub(crate) async fn set_stat(
        backend: &(impl FsAgentSource + ?Sized),
        name: &str,
        path: &str,
        follow_symlink: bool,
        attrs: FsSetAttrs,
    ) -> MicrosandboxResult<()> {
        let client = backend.fs_agent(name).await?;
        if !follow_symlink
            && attrs.size.is_some()
            && let Err(error) = super::require_fs_metadata_support(
                &client,
                Operation::SandboxFsSetStat,
                "path resize without following symlinks",
            )
        {
            // The connection has no request to drain and can return to its pool.
            client.finish();
            return Err(error);
        }
        let req = FsRequest {
            op: FsOp::SetStat {
                path: path.to_string(),
                follow_symlink,
                attrs,
            },
            bulk: None,
        };
        let resp_msg = client.request_once(MessageType::FsRequest, &req).await?;
        check_response(resp_msg)
    }

    pub(crate) async fn read_link(
        backend: &(impl FsAgentSource + ?Sized),
        name: &str,
        path: &str,
    ) -> MicrosandboxResult<String> {
        let req = FsRequest {
            op: FsOp::ReadLink {
                path: path.to_string(),
            },
            bulk: None,
        };
        let client = backend.fs_agent(name).await?;
        let resp_msg = client.request_once(MessageType::FsRequest, &req).await?;
        let resp = filesystem_response(resp_msg)?;

        if !resp.ok {
            return Err(MicrosandboxError::SandboxFsOps(
                resp.error.unwrap_or_else(|| "unknown error".into()),
            ));
        }

        match resp.data {
            Some(FsResponseData::Path(path)) => Ok(path),
            _ => Err(MicrosandboxError::SandboxFsOps(
                "unexpected response data for readlink".into(),
            )),
        }
    }

    pub(crate) async fn symlink(
        backend: &(impl FsAgentSource + ?Sized),
        name: &str,
        target: &str,
        link_path: &str,
    ) -> MicrosandboxResult<()> {
        let req = FsRequest {
            op: FsOp::Symlink {
                target: target.to_string(),
                link_path: link_path.to_string(),
                user: None,
            },
            bulk: None,
        };
        let client = backend.fs_agent(name).await?;
        let resp_msg = client.request_once(MessageType::FsRequest, &req).await?;
        check_response(resp_msg)
    }

    pub(crate) async fn real_path(
        backend: &(impl FsAgentSource + ?Sized),
        name: &str,
        path: &str,
    ) -> MicrosandboxResult<String> {
        let req = FsRequest {
            op: FsOp::RealPath {
                path: path.to_string(),
            },
            bulk: None,
        };
        let client = backend.fs_agent(name).await?;
        let resp_msg = client.request_once(MessageType::FsRequest, &req).await?;
        let resp = filesystem_response(resp_msg)?;

        if !resp.ok {
            return Err(MicrosandboxError::SandboxFsOps(
                resp.error.unwrap_or_else(|| "unknown error".into()),
            ));
        }

        match resp.data {
            Some(FsResponseData::Path(path)) => Ok(path),
            _ => Err(MicrosandboxError::SandboxFsOps(
                "unexpected response data for realpath".into(),
            )),
        }
    }

    pub(crate) async fn exists(
        backend: &(impl FsAgentSource + ?Sized),
        name: &str,
        path: &str,
    ) -> MicrosandboxResult<bool> {
        match stat(backend, name, path).await {
            Ok(_) => Ok(true),
            Err(MicrosandboxError::SandboxFsOps(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    pub(crate) async fn copy_from_host(
        backend: &(impl FsAgentSource + ?Sized),
        name: &str,
        host_path: &Path,
        guest_path: &str,
    ) -> MicrosandboxResult<()> {
        let mut file = tokio::fs::File::open(host_path).await?;
        let small_candidate = file.metadata().await?.len() <= super::FS_INLINE_WRITE_MAX;
        let first = if small_candidate {
            let mut first = Vec::with_capacity((super::FS_INLINE_WRITE_MAX + 1) as usize);
            (&mut file)
                .take(super::FS_INLINE_WRITE_MAX + 1)
                .read_to_end(&mut first)
                .await?;
            if first.len() as u64 <= super::FS_INLINE_WRITE_MAX {
                // Metadata is only a hint. EOF inside the bounded probe proves that the complete
                // owned payload can use inline without risking an unbounded control-lane stream.
                return write(backend, name, guest_path, first).await;
            }

            // The candidate grew across the cutoff. Refill the ordinary first record before raw
            // bulk opens rather than penalizing the transfer with a tiny leading record.
            while first.len() < FS_CHUNK_SIZE {
                let start = first.len();
                first.resize(FS_CHUNK_SIZE, 0);
                let n = file.read(&mut first[start..]).await?;
                first.truncate(start + n);
                if n == 0 {
                    break;
                }
            }
            Some(first)
        } else {
            None
        };

        let sink = write_stream(backend, name, guest_path).await?;
        if let Some(first) = first {
            sink.write_owned(first).await?;
        }
        loop {
            let mut buf = vec![0u8; FS_CHUNK_SIZE];
            let n = file.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            buf.truncate(n);
            sink.write_owned(buf).await?;
        }
        sink.close().await
    }

    pub(crate) async fn copy_to_host(
        backend: &(impl FsAgentSource + ?Sized),
        name: &str,
        guest_path: &str,
        host_path: &Path,
    ) -> MicrosandboxResult<()> {
        let (std_file, temp_path, host_path) = prepare_host_copy_target(host_path).await?;
        let mut file = tokio::fs::File::from_std(std_file);
        let mut stream = read_stream(backend, name, guest_path).await?;
        let mut received = 0u64;

        while let Some(chunk) = stream.recv().await? {
            file.write_all(&chunk).await?;
            received = received.checked_add(chunk.len() as u64).ok_or_else(|| {
                MicrosandboxError::SandboxFsOps(
                    "copied file size exceeds the supported u64 range".into(),
                )
            })?;
        }

        file.flush().await?;
        let written = file.metadata().await?.len();
        if written != received {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("host copy byte-count mismatch: received {received}, wrote {written}"),
            )
            .into());
        }
        drop(file);

        publish_host_copy_target(temp_path, &host_path)?;
        tracing::debug!(bytes = received, path = %host_path.display(), "copied guest file to host");
        Ok(())
    }

    async fn prepare_host_copy_target(
        host_path: &Path,
    ) -> MicrosandboxResult<(std::fs::File, tempfile::TempPath, PathBuf)> {
        // Keep publication and staging tied to the same caller-local destination even if
        // another task changes cwd while the guest transfer is awaiting data.
        let host_path = std::path::absolute(host_path)?;
        tokio::task::spawn_blocking(move || {
            let existing_permissions = match std::fs::symlink_metadata(&host_path) {
                Ok(metadata) if metadata.file_type().is_symlink() => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "refusing to replace symbolic-link destination {}",
                            host_path.display()
                        ),
                    ));
                }
                Ok(metadata) if metadata.is_dir() => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::IsADirectory,
                        format!("copy destination is a directory: {}", host_path.display()),
                    ));
                }
                Ok(metadata) => Some(metadata.permissions()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(error),
            };

            let parent = host_path
                .parent()
                .filter(|path| !path.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let file_name = host_path.file_name().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("copy destination has no file name: {}", host_path.display()),
                )
            })?;
            let prefix = format!(".{}.msb-copy-", file_name.to_string_lossy());
            let named = tempfile::Builder::new()
                .prefix(&prefix)
                .tempfile_in(parent)?;
            if let Some(permissions) = existing_permissions {
                named.as_file().set_permissions(permissions)?;
            } else {
                // NamedTempFile is owner-only by default. Set the mode explicitly so this
                // security property does not depend on a future tempfile implementation.
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;

                    named
                        .as_file()
                        .set_permissions(std::fs::Permissions::from_mode(0o600))?;
                }
            }
            let (file, path) = named.into_parts();
            Ok((file, path, host_path))
        })
        .await
        .map_err(|error| MicrosandboxError::Custom(format!("host copy worker failed: {error}")))?
        .map_err(Into::into)
    }

    fn publish_host_copy_target(
        temp_path: tempfile::TempPath,
        host_path: &Path,
    ) -> MicrosandboxResult<()> {
        // Re-check immediately before rename. Atomic rename never follows a symlink, but
        // rejecting it keeps the public behavior explicit even if the path changed mid-copy.
        match std::fs::symlink_metadata(host_path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "refusing to replace symbolic-link destination {}",
                        host_path.display()
                    ),
                )
                .into());
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }

        // Keep the final lstat+rename in one non-awaiting region. Once publication starts, task
        // cancellation cannot report failure while a detached blocking worker commits later.
        temp_path.persist(host_path).map_err(|error| error.error)?;
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        #[cfg(unix)]
        use std::os::unix::fs::{PermissionsExt, symlink};

        use super::*;

        #[test]
        fn host_copy_destination_stays_in_starting_directory() {
            const CHILD: &str = "MSB_TEST_HOST_COPY_CWD";
            if std::env::var_os(CHILD).is_none() {
                let output = std::process::Command::new(std::env::current_exe().unwrap())
                    .arg("--exact")
                    .arg("sandbox::fs::agent::tests::host_copy_destination_stays_in_starting_directory")
                    .arg("--nocapture")
                    .env(CHILD, "1")
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "{}\n{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
                assert!(
                    String::from_utf8_lossy(&output.stdout)
                        .contains("host copy path lifetime checked")
                );
                return;
            }
            // Cwd belongs to the process, so this test runs alone in a child process.
            let root = tempfile::tempdir().unwrap();
            let first = root.path().join("first");
            let second = root.path().join("second");
            std::fs::create_dir(&first).unwrap();
            std::fs::create_dir(&second).unwrap();
            std::fs::write(first.join("result.txt"), b"old first").unwrap();
            std::fs::write(second.join("result.txt"), b"keep second").unwrap();
            std::env::set_current_dir(&first).unwrap();
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let (file, temp_path, destination) =
                        prepare_host_copy_target(Path::new("result.txt"))
                            .await
                            .unwrap();
                    let mut file = tokio::fs::File::from_std(file);
                    file.write_all(b"downloaded").await.unwrap();
                    file.flush().await.unwrap();
                    drop(file);
                    // Simulate a cwd change while waiting for the final guest stream record.
                    std::env::set_current_dir(&second).unwrap();
                    publish_host_copy_target(temp_path, &destination).unwrap();
                });
            assert_eq!(
                std::fs::read(first.join("result.txt")).unwrap(),
                b"downloaded"
            );
            assert_eq!(
                std::fs::read(second.join("result.txt")).unwrap(),
                b"keep second"
            );
            std::env::set_current_dir(root.path()).unwrap();
            println!("host copy path lifetime checked");
        }

        #[tokio::test]
        async fn host_copy_target_atomically_replaces_existing_file() {
            let dir = tempfile::tempdir().unwrap();
            let destination = dir.path().join("artifact.bin");
            std::fs::write(&destination, b"old").unwrap();

            let (file, temp_path, destination) =
                prepare_host_copy_target(&destination).await.unwrap();
            let mut file = tokio::fs::File::from_std(file);
            file.write_all(b"complete replacement").await.unwrap();
            file.sync_all().await.unwrap();
            drop(file);
            publish_host_copy_target(temp_path, &destination).unwrap();

            assert_eq!(
                std::fs::read(&destination).unwrap(),
                b"complete replacement"
            );
        }

        #[cfg(unix)]
        #[tokio::test]
        async fn host_copy_target_preserves_unix_mode() {
            let dir = tempfile::tempdir().unwrap();
            let destination = dir.path().join("artifact.bin");
            std::fs::write(&destination, b"old").unwrap();
            std::fs::set_permissions(&destination, std::fs::Permissions::from_mode(0o640)).unwrap();

            let (file, temp_path, destination) =
                prepare_host_copy_target(&destination).await.unwrap();
            drop(file);
            publish_host_copy_target(temp_path, &destination).unwrap();

            assert_eq!(
                std::fs::metadata(&destination)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o640
            );
        }

        #[tokio::test]
        async fn cancelled_host_copy_removes_temp_and_keeps_destination() {
            let dir = tempfile::tempdir().unwrap();
            let destination = dir.path().join("artifact.bin");
            std::fs::write(&destination, b"original").unwrap();

            let (file, temp_path, destination) =
                prepare_host_copy_target(&destination).await.unwrap();
            let temp_name = temp_path.to_path_buf();
            drop(file);
            drop(temp_path);

            assert!(!temp_name.exists());
            assert_eq!(std::fs::read(&destination).unwrap(), b"original");
        }

        #[cfg(unix)]
        #[tokio::test]
        async fn new_host_copy_target_is_owner_only() {
            let dir = tempfile::tempdir().unwrap();
            let destination = dir.path().join("new.bin");
            let (file, temp_path, destination) =
                prepare_host_copy_target(&destination).await.unwrap();
            drop(file);
            publish_host_copy_target(temp_path, &destination).unwrap();

            assert_eq!(
                std::fs::metadata(&destination)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }

        #[cfg(unix)]
        #[tokio::test]
        async fn host_copy_rejects_symbolic_link_destination() {
            let dir = tempfile::tempdir().unwrap();
            let target = dir.path().join("target.bin");
            let destination = dir.path().join("link.bin");
            std::fs::write(&target, b"target").unwrap();
            symlink(&target, &destination).unwrap();

            let error = prepare_host_copy_target(&destination).await.unwrap_err();
            assert!(matches!(
                error,
                MicrosandboxError::Io(ref error)
                    if error.kind() == std::io::ErrorKind::InvalidInput
            ));
            assert_eq!(std::fs::read(&target).unwrap(), b"target");
        }

        #[cfg(unix)]
        #[tokio::test]
        async fn host_copy_rechecks_symbolic_link_before_publish() {
            let dir = tempfile::tempdir().unwrap();
            let target = dir.path().join("target.bin");
            let destination = dir.path().join("link.bin");
            std::fs::write(&target, b"target").unwrap();
            let (file, temp_path, destination) =
                prepare_host_copy_target(&destination).await.unwrap();
            drop(file);
            symlink(&target, &destination).unwrap();

            let error = publish_host_copy_target(temp_path, &destination).unwrap_err();
            assert!(matches!(
                error,
                MicrosandboxError::Io(ref error)
                    if error.kind() == std::io::ErrorKind::InvalidInput
            ));
            assert!(
                std::fs::symlink_metadata(&destination)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(all(feature = "local", unix))]
    #[tokio::test]
    async fn failed_write_releases_run_and_cannot_close_a_reused_handle() {
        use microsandbox_protocol::{
            codec,
            fs::{FsOp, FsRequest},
        };

        let (sb, mut peer, _stdin, _home) = crate::sandbox::lifetime::tests::fixture(None).await;
        let runtime = sb.prepared_runtime().unwrap();
        let generation = Arc::downgrade(&runtime);
        let client = sb.local_state().unwrap().client.clone();
        let offer = BulkOffer::filesystem_write();
        let mut bulk = BulkSendState::new(
            BulkKind::Filesystem,
            BulkFlow::HostToGuest,
            offer.max_record_payload,
            offer.max_record_payload as u64,
        )
        .unwrap();
        bulk.admit(offer.max_record_payload as usize).unwrap();
        // A peer ending the credit stream is a terminal write failure.
        let (tx, rx) = mpsc::channel(1);
        drop(tx);
        let mut sink = FsWriteSink::new(
            900,
            Arc::new(AgentConnection::shared(client)),
            rx,
            Some(73),
            Some(bulk),
        );
        sink.retention.get_mut().unwrap().runtime = Some(runtime);
        drop(sb);
        assert!(sink.write(b"hello").await.is_err());
        assert!(generation.upgrade().is_some());
        let cancel = codec::read_message(&mut peer).await.unwrap();
        assert_eq!(cancel.t, MessageType::BulkCancel);
        let close = codec::read_message(&mut peer).await.unwrap();
        assert!(matches!(
            close.payload::<FsRequest>().unwrap().op,
            FsOp::CloseHandle { handle: 73 }
        ));
        codec::write_message(
            &mut peer,
            &Message::with_payload(
                MessageType::FsResponse,
                close.id,
                &FsResponse {
                    ok: true,
                    error: None,
                    data: None,
                },
            )
            .unwrap(),
        )
        .await
        .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while generation.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("failed sink must release its run even while retained");
        assert!(sink.write(b"later").await.is_err());
        assert!(sink.close().await.is_err());
        // Cleanup has already closed ID 73. No second close or EOF may be sent.
        if let Ok(message) = tokio::time::timeout(
            std::time::Duration::from_millis(30),
            codec::read_message(&mut peer),
        )
        .await
        {
            assert!(message.is_err(), "failed sink sent another request");
        }
    }

    struct OneAgent(Arc<crate::agent::AgentClient>);

    impl FsAgentSource for OneAgent {
        fn fs_agent<'a>(
            &'a self,
            _name: &'a str,
        ) -> futures::future::BoxFuture<'a, MicrosandboxResult<AgentConnection>> {
            let client = Arc::clone(&self.0);
            Box::pin(async move { Ok(AgentConnection::shared(client)) })
        }
    }

    #[tokio::test]
    async fn directory_metadata_guard_refuses_generation_14_before_open() {
        use microsandbox_protocol::{
            codec,
            fs::{FsOp, FsRequest, FsResponseData},
        };

        let (client, mut peer) = crate::test_support::agent_client_pair_with_generation(14).await;
        let client = AgentConnection::shared(Arc::new(client));
        let result = require_fs_metadata_support(
            &client,
            Operation::SandboxFsOpenDir,
            "directory handle metadata",
        );
        assert!(matches!(
            result,
            Err(MicrosandboxError::Unsupported {
                op: Operation::SandboxFsOpenDir,
                ..
            })
        ));
        crate::test_support::expect_silence(&mut peer).await;

        let open = agent::open_dir(&client, "/tmp");
        let guest = async {
            let request = codec::read_message(&mut peer).await.unwrap();
            assert_eq!(request.t, MessageType::FsRequest);
            assert!(matches!(
                request.payload::<FsRequest>().unwrap().op,
                FsOp::OpenDir { .. }
            ));
            let response = Message::with_payload(
                MessageType::FsResponse,
                request.id,
                &FsResponse {
                    ok: true,
                    error: None,
                    data: Some(FsResponseData::Handle(73)),
                },
            )
            .unwrap();
            codec::write_message(&mut peer, &response).await.unwrap();
        };
        let (opened, ()) = tokio::join!(open, guest);
        assert_eq!(opened.unwrap(), 73);
    }

    #[tokio::test]
    async fn handle_timestamp_guard_refuses_mixed_update_on_generation_14() {
        use microsandbox_protocol::{
            codec,
            fs::{FsOp, FsRequest},
        };

        let (client, mut peer) = crate::test_support::agent_client_pair_with_generation(14).await;
        let client = Arc::new(AgentConnection::shared(Arc::new(client)));
        let handle = FsHandle::new(73, client, None);

        let attrs = FsSetAttrs {
            size: Some(3),
            mtime: Some(1_000),
            ..Default::default()
        };
        let result = handle.set_stat_with_descriptor_times(attrs).await;
        assert!(matches!(
            result,
            Err(MicrosandboxError::Unsupported {
                op: Operation::SandboxFsSetStatHandle,
                ..
            })
        ));
        crate::test_support::expect_silence(&mut peer).await;

        let resize = handle.set_stat_with_descriptor_times(FsSetAttrs {
            size: Some(3),
            ..Default::default()
        });
        let guest = async {
            let request = codec::read_message(&mut peer).await.unwrap();
            assert_eq!(request.t, MessageType::FsRequest);
            assert!(matches!(
                request.payload::<FsRequest>().unwrap().op,
                FsOp::FSetStat {
                    handle: 73,
                    attrs: FsSetAttrs {
                        size: Some(3),
                        mtime: None,
                        ..
                    }
                }
            ));
            let response = Message::with_payload(
                MessageType::FsResponse,
                request.id,
                &FsResponse {
                    ok: true,
                    error: None,
                    data: None,
                },
            )
            .unwrap();
            codec::write_message(&mut peer, &response).await.unwrap();
        };
        let (resized, ()) = tokio::join!(resize, guest);
        resized.unwrap();
        handle.transfer_close();
    }

    #[tokio::test]
    async fn read_stream_close_releases_legacy_backpressure_before_waiting_for_handle_close() {
        use microsandbox_protocol::{
            bulk::BULK_PROTOCOL_VERSION,
            codec,
            fs::{FsData, FsOp, FsRequest},
        };

        let generation = BULK_PROTOCOL_VERSION - 1;
        let (client, mut peer) =
            crate::test_support::agent_client_pair_with_generation(generation).await;
        let client = Arc::new(AgentConnection::shared(Arc::new(client)));
        let open = agent::read_handle_stream_on(client, 73, 0, None, Some(73));
        let (stream, read) = tokio::join!(open, codec::read_message(&mut peer));
        let mut stream = stream.unwrap();
        let read = read.unwrap();
        assert!(read.payload::<FsRequest>().unwrap().bulk.is_none());

        let chunk = FsData { data: vec![1; 16] };
        let mut message = Message::with_payload(MessageType::FsData, read.id, &chunk).unwrap();
        message.v = generation;
        // Queue more chunks than the agent reader and typed stream can buffer.
        for _ in 0..32 {
            codec::write_message(&mut peer, &message).await.unwrap();
        }

        let guest = async {
            let close = codec::read_message(&mut peer).await.unwrap();
            assert!(matches!(
                close.payload::<FsRequest>().unwrap().op,
                FsOp::CloseHandle { handle: 73 }
            ));
            let response = FsResponse {
                ok: true,
                error: None,
                data: None,
            };
            let mut reply =
                Message::with_payload(MessageType::FsResponse, close.id, &response).unwrap();
            reply.v = generation;
            codec::write_message(&mut peer, &reply).await.unwrap();
        };
        let (closed, ()) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(stream.close(), guest)
        })
        .await
        .expect("unread legacy chunks must not block the close reply");
        closed.unwrap();
        assert!(stream.rx.is_empty());
    }

    #[tokio::test]
    async fn read_stream_close_sends_bulk_cancel_before_returning() {
        use microsandbox_protocol::{
            bulk::{BulkCancel, BulkCancelReason, BulkFlow, BulkKind},
            codec,
        };

        let (client, mut peer) = crate::test_support::agent_client_pair().await;
        let bulk = BulkReceiveState::new(
            BulkKind::Filesystem,
            BulkFlow::GuestToHost,
            microsandbox_protocol::bulk::DEFAULT_FILESYSTEM_BULK_RECORD_PAYLOAD,
            microsandbox_protocol::bulk::DEFAULT_BULK_WINDOW,
            microsandbox_protocol::bulk::DEFAULT_BULK_WINDOW,
        )
        .unwrap();
        let (_tx, rx) = mpsc::channel(1);
        let stream = FsReadStream::with_connection_and_close(
            900,
            rx,
            Arc::new(AgentConnection::shared(Arc::new(client))),
            None,
            Some(bulk),
        );
        let task = tokio::spawn(async move {
            let mut stream = stream;
            stream.close().await
        });

        let cancel = codec::read_message(&mut peer).await.unwrap();
        assert_eq!(cancel.id, 900);
        assert_eq!(cancel.t, MessageType::BulkCancel);
        let cancel: BulkCancel = cancel.payload().unwrap();
        assert_eq!(cancel.kind, BulkKind::Filesystem);
        assert_eq!(cancel.reason, BulkCancelReason::CallerCancelled);
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn set_stat_no_follow_resize_refuses_older_guest_before_dispatch() {
        let (client, mut peer) = crate::test_support::agent_client_pair_with_generation(14).await;
        let source = OneAgent(Arc::new(client));
        let error = agent::set_stat(
            &source,
            "sandbox",
            "/tmp/target",
            false,
            FsSetAttrs {
                size: Some(0),
                ..FsSetAttrs::default()
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(
            error,
            MicrosandboxError::Unsupported {
                op: Operation::SandboxFsSetStat,
                reason: UnsupportedReason::NotAvailable(_),
            }
        ));
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(50),
                microsandbox_protocol::codec::read_message(&mut peer),
            )
            .await
            .is_err(),
            "unsupported SetStat must not reach the guest"
        );
    }

    #[tokio::test]
    async fn set_stat_no_follow_resize_accepts_generation_15() {
        use microsandbox_protocol::{
            codec,
            fs::{FsOp, FsRequest},
        };

        let (client, mut peer) = crate::test_support::agent_client_pair_with_generation(15).await;
        let source = OneAgent(Arc::new(client));
        let task = tokio::spawn(async move {
            agent::set_stat(
                &source,
                "sandbox",
                "/tmp/target",
                false,
                FsSetAttrs {
                    size: Some(2),
                    ..FsSetAttrs::default()
                },
            )
            .await
        });

        let request = codec::read_message(&mut peer).await.unwrap();
        assert_eq!(request.t, MessageType::FsRequest);
        assert!(matches!(
            request.payload::<FsRequest>().unwrap().op,
            FsOp::SetStat {
                follow_symlink: false,
                attrs: FsSetAttrs { size: Some(2), .. },
                ..
            }
        ));
        codec::write_message(
            &mut peer,
            &Message::with_payload(
                MessageType::FsResponse,
                request.id,
                &FsResponse {
                    ok: true,
                    error: None,
                    data: None,
                },
            )
            .unwrap(),
        )
        .await
        .unwrap();
        task.await.unwrap().unwrap();
    }

    #[test]
    fn only_exact_owned_small_filesystem_writes_stay_inline() {
        assert!(!should_offer_fs_write_bulk(false, true, None));
        assert!(!should_offer_fs_write_bulk(true, true, Some(0)));
        assert!(!should_offer_fs_write_bulk(
            true,
            true,
            Some(FS_INLINE_WRITE_MAX)
        ));
        assert!(should_offer_fs_write_bulk(
            true,
            true,
            Some(FS_INLINE_WRITE_MAX + 1)
        ));
        assert!(should_offer_fs_write_bulk(true, true, None));
        assert!(should_offer_fs_write_bulk(
            true,
            false,
            Some(FS_INLINE_WRITE_MAX)
        ));
    }

    #[test]
    fn filesystem_bulk_read_window_negotiates_and_clamps() {
        use microsandbox_protocol::bulk::{
            DEFAULT_BULK_WINDOW, DEFAULT_FILESYSTEM_BULK_WINDOW, MAX_BULK_WINDOW,
        };

        assert_eq!(
            agent::resolve_filesystem_bulk_read_window(None),
            DEFAULT_BULK_WINDOW
        );
        assert_eq!(
            agent::resolve_filesystem_bulk_read_window(Some(0)),
            DEFAULT_BULK_WINDOW
        );
        assert_eq!(
            agent::resolve_filesystem_bulk_read_window(Some(DEFAULT_BULK_WINDOW - 1)),
            DEFAULT_BULK_WINDOW
        );
        assert_eq!(
            agent::resolve_filesystem_bulk_read_window(Some(DEFAULT_FILESYSTEM_BULK_WINDOW)),
            DEFAULT_FILESYSTEM_BULK_WINDOW
        );
        assert_eq!(
            agent::resolve_filesystem_bulk_read_window(Some(MAX_BULK_WINDOW)),
            DEFAULT_FILESYSTEM_BULK_WINDOW
        );
    }

    #[tokio::test]
    async fn read_stream_rejects_channel_close_without_terminal_response() {
        let (tx, rx) = mpsc::channel(1);
        drop(tx);
        let mut stream = FsReadStream {
            id: 1,
            rx,
            client: None,
            close_handle: None,
            finished: false,
            bulk: None,
            bulk_finish_seen: false,
            runtime: None,
            file: None,
            executor: None,
        };

        let error = stream.recv().await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("closed before terminal response")
        );
    }

    #[tokio::test]
    async fn read_stream_requires_finish_for_bulk_success() {
        for bulk in [false, true] {
            let (tx, rx) = mpsc::channel(1);
            let response = FsResponse {
                ok: true,
                error: None,
                data: None,
            };
            tx.send(AgentFrame::Control(
                Message::with_payload(MessageType::FsResponse, 1, &response).unwrap(),
            ))
            .await
            .unwrap();
            drop(tx);

            let mut stream = FsReadStream {
                id: 1,
                rx,
                client: None,
                close_handle: None,
                finished: false,
                bulk: bulk.then(|| {
                    BulkReceiveState::new(
                        BulkKind::Filesystem,
                        BulkFlow::GuestToHost,
                        microsandbox_protocol::bulk::DEFAULT_BULK_RECORD_PAYLOAD,
                        microsandbox_protocol::bulk::DEFAULT_BULK_WINDOW,
                        microsandbox_protocol::bulk::DEFAULT_BULK_WINDOW,
                    )
                    .unwrap()
                }),
                bulk_finish_seen: false,
                runtime: None,
                file: None,
                executor: None,
            };

            if bulk {
                let error = stream.recv().await.unwrap_err();
                assert!(error.to_string().contains("without an exact finish marker"));
            } else {
                assert!(stream.recv().await.unwrap().is_none());
            }
            assert!(stream.recv().await.unwrap().is_none());
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod pause_tests {
    use microsandbox_protocol::core::{CoreError, CoreErrorKind};

    use super::*;

    fn paused_response() -> Message {
        Message::with_payload(
            MessageType::CoreError,
            1,
            &CoreError {
                kind: CoreErrorKind::InvalidSession,
                message: "sandbox is paused; resume it before starting guest work".into(),
                offending_type: None,
                init_failure: None,
                workload_failure: None,
            },
        )
        .unwrap()
    }

    #[test]
    fn filesystem_error_preserves_paused_diagnostic() {
        let error = filesystem_response(paused_response()).unwrap_err();
        assert!(matches!(error, MicrosandboxError::Runtime(_)));
        assert!(error.to_string().contains("sandbox is paused"));
    }

    #[test]
    fn filesystem_response_rejects_unexpected_envelope() {
        let mut message = paused_response();
        message.t = MessageType::Pong;
        let error = filesystem_response(message).unwrap_err();
        assert!(error.to_string().contains("agent returned"));
    }

    #[test]
    fn filesystem_response_retains_normal_success_and_failure() {
        for ok in [true, false] {
            let response = FsResponse {
                ok,
                error: (!ok).then(|| "permission denied".to_string()),
                data: None,
            };
            let message = Message::with_payload(MessageType::FsResponse, 1, &response).unwrap();
            let result = check_response(message);
            if ok {
                assert!(result.is_ok());
            } else {
                assert!(matches!(result, Err(MicrosandboxError::SandboxFsOps(_))));
            }
        }
    }

    #[tokio::test]
    async fn filesystem_read_stream_preserves_rejection_instead_of_eof() {
        let (tx, rx) = mpsc::channel(1);
        tx.send(AgentFrame::Control(paused_response()))
            .await
            .unwrap();
        let mut stream = FsReadStream {
            id: 1,
            rx,
            client: None,
            close_handle: None,
            finished: false,
            bulk: None,
            bulk_finish_seen: false,
            runtime: None,
            file: None,
            executor: None,
        };
        let result = tokio::time::timeout(std::time::Duration::from_secs(1), stream.recv())
            .await
            .expect("a read rejection must not be discarded");
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("sandbox is paused")
        );
    }

    #[tokio::test]
    async fn filesystem_stream_rejection_does_not_wait_for_channel_close() {
        let (tx, mut rx) = mpsc::channel(1);
        tx.send(AgentFrame::Control(paused_response()))
            .await
            .unwrap();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            wait_for_ok_frame_response(&mut rx),
        )
        .await
        .expect("core.error must terminate the stream even with its sender alive");
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("sandbox is paused")
        );
    }

    #[tokio::test]
    async fn filesystem_bulk_acceptance_preserves_paused_rejection() {
        for (offer, flow) in [
            (BulkOffer::filesystem_read(), BulkFlow::GuestToHost),
            (BulkOffer::filesystem_write(), BulkFlow::HostToGuest),
        ] {
            let (tx, mut rx) = mpsc::channel(1);
            tx.send(AgentFrame::Control(paused_response()))
                .await
                .unwrap();
            // Keep the sender alive: the rejection, not a later channel close, is terminal.
            let result = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                receive_fs_bulk_acceptance(&mut rx, offer, flow.mask()),
            )
            .await
            .expect("bulk negotiation must not discard core.error");
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("sandbox is paused")
            );
        }
    }

    #[tokio::test]
    async fn filesystem_bulk_credit_preserves_terminal_rejection() {
        let offer = BulkOffer::filesystem_write();
        let mut sender = BulkSendState::new(
            BulkKind::Filesystem,
            BulkFlow::HostToGuest,
            offer.max_record_payload,
            offer.max_record_payload as u64,
        )
        .unwrap();
        let (tx, mut rx) = mpsc::channel(1);
        tx.send(AgentFrame::Control(paused_response()))
            .await
            .unwrap();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            apply_next_fs_write_credit(&mut rx, &mut sender),
        )
        .await
        .expect("a terminal rejection must interrupt a credit wait");
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("sandbox is paused")
        );
    }
}

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

pub use super::fs_handle::FsHandle;
pub use microsandbox_protocol::fs::{FsOpenOptions, FsSetAttrs};
