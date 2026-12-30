//! Rotation-aware multi-file log streaming.
//!
//! The public entry points are keyed by sandbox name:
//!
//! - [`boot_error`] returns the latest backend-provided startup diagnostic.
//! - [`read_logs`] routes a bounded snapshot through the selected backend.
//! - [`follow_logs`] routes filtered history plus live output through the
//!   selected backend.
//! - [`log_stream`] returns a [`futures::Stream`] over the same
//!   local files, suitable for live-tailing or replaying a fixed range.
//!   Uses filesystem change notifications (the `notify` crate) for
//!   live updates with a fallback poll, and stamps each entry with
//!   an opaque [`LogCursor`] for exact per-source resume.
//!
//! # Files read
//!
//! - `exec.log` + rotated siblings (`exec.log.1` ... `exec.log.4`):
//!   JSON Lines, captured stdout / stderr / pty output written by
//!   the runtime relay tap. Rotates at 10 MiB per file, retains up
//!   to four historical files on disk (~40 MiB ceiling).
//! - `runtime.log` + rotated siblings (`runtime.log.1` ...
//!   `runtime.log.4`): plain text, runtime diagnostics. Only read
//!   when `System` is in the requested sources. On Linux and macOS
//!   it rotates at 10 MiB per file and retains up to four
//!   historical files; on Windows the runtime appends to one file.
//! - `kernel.log`: plain text, guest kernel console. Only read when
//!   `System` is in the requested sources. Does not rotate.
//!
//! Adding a new log file type is one entry in `LOG_FILES`.
//!
//! # Ordering contract
//!
//! - [`read_logs`] returns entries in strict chronological order
//!   (it sorts by timestamp before returning).
//! - [`log_stream`] preserves chronological order **within each
//!   source** but emits **across sources** in "as parsed" order —
//!   a `runtime.log` entry timestamped slightly earlier than an
//!   `exec.log` entry may be yielded after it if the `exec.log`
//!   read landed first. Use [`read_logs`] if you need strict
//!   global ordering.
//!
//! # Keeping up
//!
//! [`log_stream`] holds an open file descriptor on each file it is
//! reading. Because rotation is a `rename` (not a delete), the FD
//! remains valid across rotations: the stream can drain whatever
//! the producer wrote to the now-rotated file before transitioning
//! to the new active file.
//!
//! However, the producer caps disk retention at four rotated files
//! (~40 MiB). If a consumer falls behind enough that the inode it
//! was reading rotates past that retention window before the
//! stream catches up, the file is overwritten and lost. When that
//! happens, the stream yields
//! [`crate::MicrosandboxError::MissedRotation`]
//! and ends. Hard-fail by design — restart from
//! [`LogStreamStart::Beginning`], [`LogStreamStart::Since`] with
//! the current time, or [`LogStreamStart::From`] with the cursor
//! of the last entry successfully consumed.

mod cursor;
mod event;
#[cfg(all(unix, feature = "local"))]
mod event_all;
mod event_cursor;
#[cfg(all(unix, feature = "local"))]
mod event_replay;
#[cfg(feature = "local")]
mod logger;
mod parser;
/// Read private JSONL segments containing sandbox logs or policy events.
#[cfg(feature = "local")]
pub mod jsonl {
    pub use microsandbox_runtime::logging::jsonl::{Data, Record, SegmentReader};
}

mod stream;
mod types;
mod watch;

pub use cursor::{LogCursor, LogCursorParseError};
pub use event::{
    EventStream, EventStreamOptions, EventStreamScope, EventStreamStart, NetworkDetails,
    NetworkEventDetails, NetworkEventKind, NetworkEventOutcome, NetworkEventRecord,
    NetworkEventSecret, SandboxEvent, SandboxEventData,
};
pub use event_cursor::{EventCursor, EventCursorParseError};
#[cfg(feature = "local")]
pub use logger::{RegisteredSandboxLogger, SandboxLogger};
pub use microsandbox_protocol::core::InitFailureReason;
#[cfg(feature = "local")]
pub use microsandbox_runtime::boot_error::{BootError, BootErrorStage};
pub use microsandbox_types::network_event::NetworkEventFilter;
pub use microsandbox_types::network_event::{
    EventCategory, EventRecordingFilter, EventRecordingSelector,
};
pub use stream::{LogStreamOptions, LogStreamStart};
#[cfg(not(feature = "local"))]
pub use types::{BootError, BootErrorStage};
pub use types::{LogEntry, LogOptions, LogSource};
pub use watch::{LogRegistration, LogRegistry, RegistryStatsSnapshot};

#[cfg(feature = "local")]
use std::path::PathBuf;

#[cfg(feature = "local")]
use futures::Stream;

#[cfg(feature = "local")]
use crate::host_file::HostFilePolicy;
#[cfg(feature = "local")]
use logger::default_logger;
#[cfg(feature = "local")]
use stream::{LogEngine, LogFileConfig, LogFileFormat};

#[cfg(feature = "local")]
use crate::MicrosandboxError;
use crate::MicrosandboxResult;
#[cfg(feature = "local")]
use crate::context::LocalContext;
use crate::context::sandbox::LogStream;

//--------------------------------------------------------------------------------------------------
// LOG_FILES
//--------------------------------------------------------------------------------------------------

/// The set of log files microsandbox produces. Add a new file
/// type by adding an entry here — the [`LogEngine`] opens a
/// reader for any entry whose `produces` list intersects the
/// caller's requested sources.
#[cfg(feature = "local")]
const LOG_FILES: &[LogFileConfig] = &[
    LogFileConfig {
        filename: "exec.log",
        format: LogFileFormat::Jsonl,
        max_rotation_index: 4,
        produces: &[
            LogSource::Stdout,
            LogSource::Stderr,
            LogSource::Output,
            LogSource::System,
        ],
    },
    LogFileConfig {
        filename: "runtime.log",
        format: LogFileFormat::Text,
        // Only Unix runtimes rotate runtime.log. Elsewhere the runtime
        // appends to one file, and `FileHandle::generation_of_meta`
        // hashes the file length, so every append would look like a
        // rotation the walker cannot place.
        max_rotation_index: if cfg!(unix) { 4 } else { 0 },
        produces: &[LogSource::System],
    },
    LogFileConfig {
        filename: "kernel.log",
        format: LogFileFormat::Text,
        max_rotation_index: 0,
        produces: &[LogSource::System],
    },
];

//--------------------------------------------------------------------------------------------------
// Public API
//--------------------------------------------------------------------------------------------------

/// Chronologically sorted log snapshot plus the cursor at the end
/// of the drained on-disk content.
#[derive(Debug, Clone)]
pub struct LogSnapshot {
    /// Entries matching the requested [`LogOptions`].
    pub entries: Vec<LogEntry>,

    /// Cursor positioned after all content consumed for the
    /// snapshot, including entries later removed by `tail` /
    /// `until` filtering.
    pub cursor: LogCursor,
}

/// Compute the on-disk log directory for a sandbox name.
#[cfg(feature = "local")]
pub fn log_dir_for(name: &str) -> PathBuf {
    default_logger(name)
        .map(|logger| logger.log_dir)
        .unwrap_or_else(|_| {
            microsandbox_utils::resolve_home()
                .join(microsandbox_utils::SANDBOXES_SUBDIR)
                .join(name)
                .join("logs")
        })
}

/// Compute the on-disk log directory for an explicit local backend.
#[cfg(feature = "local")]
pub(crate) fn log_dir_for_local(local: &LocalContext, name: &str) -> PathBuf {
    local.config().sandboxes_dir().join(name).join("logs")
}

/// Read all matching log entries for the named sandbox.
///
/// Sandbox names are limited to 128 UTF-8 bytes.
///
/// Routes through the selected backend. Local entries are sorted by timestamp
/// (strict chronological order across all sources) and return
/// [`MicrosandboxError::SandboxNotFound`] if the sandbox's log directory does
/// not exist. Backends without bounded log snapshots return a typed
/// [`MicrosandboxError::Unsupported`] error.
///
/// The local implementation drains [`log_stream`] with `follow: false` and
/// sorts post-collect; `until` and `tail` are applied post-collect because the
/// stream's per-source ordering doesn't match snapshot's "filter after sort"
/// contract.
pub async fn read_logs(name: &str, opts: &LogOptions) -> MicrosandboxResult<Vec<LogEntry>> {
    let backend = crate::context::configured_context_async().await;
    backend
        .sandbox_ops()
        .logs(backend.clone(), name, opts)
        .await
}

/// Replay filtered history, then follow new entries through the selected backend.
///
/// The backend owns any snapshot-to-stream cursor handoff. Backends that cannot
/// satisfy a requested filter return a typed [`MicrosandboxError::Unsupported`]
/// error.
pub async fn follow_logs(name: &str, opts: &LogOptions) -> MicrosandboxResult<LogStream> {
    let backend = crate::context::configured_context_async().await;
    backend
        .sandbox_ops()
        .follow_logs(backend.clone(), name, opts)
        .await
}

/// Return the most recent startup diagnostic for the named sandbox, when any.
///
/// Local sandboxes read the same persisted record used to produce
/// [`MicrosandboxError::BootStart`] during create/start. The cloud backend
/// currently returns `None` because its API has no boot-error concept yet.
pub async fn boot_error(name: &str) -> MicrosandboxResult<Option<BootError>> {
    let backend = crate::context::configured_context_async().await;
    backend
        .sandbox_ops()
        .boot_error(backend.clone(), name)
        .await
}

/// Read all matching log entries through an explicit local backend.
#[cfg(feature = "local")]
pub(crate) async fn read_logs_local(
    local: &LocalContext,
    name: &str,
    opts: &LogOptions,
) -> MicrosandboxResult<Vec<LogEntry>> {
    Ok(read_logs_snapshot_local(local, name, opts).await?.entries)
}

/// Read a filtered snapshot and cursor through an explicit local backend.
#[cfg(feature = "local")]
pub(crate) async fn read_logs_snapshot_local(
    local: &LocalContext,
    name: &str,
    opts: &LogOptions,
) -> MicrosandboxResult<LogSnapshot> {
    SandboxLogger::for_local(local, name)
        .read_snapshot(opts)
        .await
}

/// Read all matching local log entries and return the snapshot end cursor.
///
/// This is useful when handing a bounded historical read to
/// [`log_stream`] with [`LogStreamStart::From`] without losing log
/// lines written between the snapshot drain and follow startup.
#[cfg(feature = "local")]
pub async fn read_logs_snapshot(name: &str, opts: &LogOptions) -> MicrosandboxResult<LogSnapshot> {
    default_logger(name)?.read_snapshot(opts).await
}

#[cfg(feature = "local")]
async fn read_logs_snapshot_from_dir(
    name: &str,
    log_dir: PathBuf,
    opts: &LogOptions,
    host_file_policy: HostFilePolicy,
) -> MicrosandboxResult<LogSnapshot> {
    crate::sandbox::validate_sandbox_name(name)?;
    let stream_opts = LogStreamOptions {
        sources: opts.sources.clone(),
        // Push `since` into the parser when possible so early
        // entries are discarded at parse time rather than after.
        start: opts.since.map(LogStreamStart::Since).unwrap_or_default(),
        until: None,
        follow: false,
    };
    if !tokio::fs::try_exists(&log_dir).await.unwrap_or(false) {
        return Err(MicrosandboxError::SandboxNotFound(name.to_string()));
    }
    let sources = LogSource::effective(&stream_opts.sources);
    let engine = LogEngine::new(
        log_dir,
        LOG_FILES,
        sources,
        &stream_opts.start,
        stream_opts.until,
        stream_opts.follow,
        host_file_policy,
    )
    .await?;
    let (mut entries, cursor) = engine.drain_sorted_snapshot().await?;
    opts.apply_to(&mut entries);
    Ok(LogSnapshot { entries, cursor })
}

/// Stream log entries for the named sandbox.
///
/// Sandbox names are limited to 128 UTF-8 bytes.
///
/// Returns [`MicrosandboxError::SandboxNotFound`] if the sandbox's
/// log directory doesn't exist. Within each source, entries are
/// chronological; across sources, ordering is "as parsed."
#[cfg(feature = "local")]
pub async fn log_stream(
    name: &str,
    opts: &LogStreamOptions,
) -> MicrosandboxResult<impl Stream<Item = MicrosandboxResult<LogEntry>> + Send + 'static + use<>> {
    let logger = default_logger(name)?;
    log_stream_from_dir(name, logger.log_dir, opts, logger.host_file_policy).await
}

/// Stream log entries through an explicit local backend.
#[cfg(feature = "local")]
pub(crate) async fn log_stream_local(
    local: &LocalContext,
    name: &str,
    opts: &LogStreamOptions,
) -> MicrosandboxResult<impl Stream<Item = MicrosandboxResult<LogEntry>> + Send + 'static + use<>> {
    let logger = SandboxLogger::for_local(local, name);
    log_stream_from_dir(name, logger.log_dir, opts, logger.host_file_policy).await
}

#[cfg(feature = "local")]
async fn log_stream_from_dir(
    name: &str,
    log_dir: PathBuf,
    opts: &LogStreamOptions,
    host_file_policy: HostFilePolicy,
) -> MicrosandboxResult<impl Stream<Item = MicrosandboxResult<LogEntry>> + Send + 'static + use<>> {
    crate::sandbox::validate_sandbox_name(name)?;
    if !tokio::fs::try_exists(&log_dir).await.unwrap_or(false) {
        return Err(MicrosandboxError::SandboxNotFound(name.to_string()));
    }
    let sources = LogSource::effective(&opts.sources);
    let engine = LogEngine::new(
        log_dir,
        LOG_FILES,
        sources,
        &opts.start,
        opts.until,
        opts.follow,
        host_file_policy,
    )
    .await?;
    Ok(engine.into_stream())
}

/// Stream from an explicit directory, waking from a shared
/// [`LogRegistry`](watch::LogRegistry) subscription rather than
/// a private watcher. Always follows — a non-follow read has no wake
/// source and takes [`log_stream_from_dir`] / the snapshot path.
#[cfg(feature = "local")]
pub(crate) async fn log_stream_from_dir_registry(
    name: &str,
    log_dir: PathBuf,
    opts: &LogStreamOptions,
    subscription: watch::LogSubscription,
    host_file_policy: HostFilePolicy,
) -> MicrosandboxResult<impl Stream<Item = MicrosandboxResult<LogEntry>> + Send + 'static + use<>> {
    crate::sandbox::validate_sandbox_name(name)?;
    if !tokio::fs::try_exists(&log_dir).await.unwrap_or(false) {
        return Err(MicrosandboxError::SandboxNotFound(name.to_string()));
    }
    let sources = LogSource::effective(&opts.sources);
    let engine = LogEngine::new_registry(
        log_dir,
        LOG_FILES,
        sources,
        &opts.start,
        opts.until,
        subscription,
        host_file_policy,
    )
    .await?;
    Ok(engine.into_stream())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(all(test, unix, feature = "local"))]
mod tests;
