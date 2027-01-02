//! Exec session management: spawning processes with PTY or pipe I/O.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ffi::{CStr, CString, OsStr, OsString};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::{iter, mem, ptr};

use nix::fcntl::OFlag;
use nix::pty;
use nix::sys::signal::Signal;
use nix::unistd::pipe2;
use tokio::io::AsyncReadExt;
use tokio::io::unix::AsyncFd;
use tokio::sync::{Notify, Semaphore, mpsc, oneshot};

use microsandbox_protocol::bulk::BulkRecord;
use microsandbox_protocol::exec::{ExecFailed, ExecFailureKind, ExecLimits, ExecRequest};
use microsandbox_protocol::transport::{ClientIncarnation, relay_client_slot};

use crate::config::SecurityProfile;
use crate::error::{AgentdError, AgentdResult};
use crate::exec_output::OutputWindow;
use crate::process::{ProcessExitWatcher, ProcessIdentity, ProcessManager};
use crate::rlimit;
use crate::serial::InputCharge;
use crate::workload::WorkloadPlacement;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const LINUX_CAPABILITY_VERSION_3: u32 = 0x20080522;
const CAP_SYS_ADMIN: u32 = 21;
const CAP_WORD_BITS: u32 = 32;
const PR_CAPBSET_DROP: libc::c_int = 24;
const PR_CAP_AMBIENT: libc::c_int = 47;
const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_int = 4;
const DEFAULT_USER_SPEC: &str = "0:0";

/// Failure stage reported for every pipe-mode launch error.
const PIPE_LAUNCH_STAGE: &str = "Command::spawn";

/// Bound only the drain after the tracked process exits, not its total output.
/// Linux PTYs have a 640 KiB flip-buffer budget plus the 4 KiB N_TTY buffer;
/// 1 MiB covers that queued tail while a continuously writing descendant cannot
/// keep a completed execution alive. Preserve output-window backpressure while
/// sending these bytes; a wall-clock deadline could discard a slow reader's tail.
const PTY_EXIT_DRAIN_LIMIT: usize = 1024 * 1024;

/// Aggregate guest-to-host data retained outside the serial output buffer.
const SESSION_OUTPUT_BYTE_CAPACITY: usize = 32 * 1024 * 1024;

/// Allocation granularity used by the data budget.
const SESSION_OUTPUT_BUDGET_GRANULE: usize = 4096;

/// Maximum number of data or control events waiting for the serial writer.
const SESSION_OUTPUT_ITEM_CAPACITY: usize = 1024;

/// Maximum number of records waiting for the independently scheduled bulk writer.
pub(crate) const SESSION_BULK_OUTPUT_ITEM_CAPACITY: usize = 256;

/// Maximum lifecycle commands waiting for the dedicated bulk scheduler.
const SESSION_BULK_COMMAND_CAPACITY: usize = 128;

//--------------------------------------------------------------------------------------------------
// Functions: classify
//--------------------------------------------------------------------------------------------------

/// Map an `errno` integer to its standard symbolic name. Returns
/// `None` for unrecognized values; we only enumerate the ones that
/// can plausibly come out of fork/exec/setrlimit/setuid paths.
fn errno_name(e: i32) -> Option<&'static str> {
    match e {
        libc::E2BIG => Some("E2BIG"),
        libc::EACCES => Some("EACCES"),
        libc::EAGAIN => Some("EAGAIN"),
        libc::EBUSY => Some("EBUSY"),
        libc::EFAULT => Some("EFAULT"),
        libc::EINVAL => Some("EINVAL"),
        libc::EIO => Some("EIO"),
        libc::EISDIR => Some("EISDIR"),
        libc::ELOOP => Some("ELOOP"),
        libc::EMFILE => Some("EMFILE"),
        libc::ENAMETOOLONG => Some("ENAMETOOLONG"),
        libc::ENFILE => Some("ENFILE"),
        libc::ENOENT => Some("ENOENT"),
        libc::ENOEXEC => Some("ENOEXEC"),
        libc::ENOMEM => Some("ENOMEM"),
        libc::ENOSYS => Some("ENOSYS"),
        libc::ENOTDIR => Some("ENOTDIR"),
        libc::ENXIO => Some("ENXIO"),
        libc::EPERM => Some("EPERM"),
        libc::ETXTBSY => Some("ETXTBSY"),
        _ => None,
    }
}

/// Classify a fork/exec-time `errno` into one of the
/// `ExecFailureKind` buckets.
///
/// ENOENT is ambiguous in principle (missing binary vs. missing
/// cwd), but in practice it's overwhelmingly the binary — the cwd
/// is set in `pre_exec` *before* execvp, and a bad cwd would more
/// commonly produce ENOTDIR (path component isn't a directory) or
/// EACCES (no permission to chdir). We classify ENOENT as
/// `NotFound` and ENOTDIR as `BadCwd`. Edge cases of "bad cwd that
/// happens to ENOENT" fall through with the message "spawn 'cmd':
/// No such file or directory" which is still understandable.
fn classify_spawn_errno(errno: i32) -> ExecFailureKind {
    match errno {
        libc::ENOENT => ExecFailureKind::NotFound,
        libc::ENOTDIR => ExecFailureKind::BadCwd,
        libc::EACCES | libc::EPERM => ExecFailureKind::PermissionDenied,
        libc::ENOEXEC => ExecFailureKind::NotExecutable,
        libc::EISDIR => ExecFailureKind::NotExecutable,
        libc::ETXTBSY => ExecFailureKind::NotExecutable,
        libc::E2BIG | libc::ELOOP | libc::ENAMETOOLONG | libc::EFAULT => ExecFailureKind::BadArgs,
        libc::EMFILE | libc::ENFILE => ExecFailureKind::ResourceLimit,
        libc::EAGAIN => ExecFailureKind::ResourceLimit,
        libc::ENOMEM => ExecFailureKind::OutOfMemory,
        libc::EINVAL => ExecFailureKind::Other,
        _ => ExecFailureKind::Other,
    }
}

/// Build a `ExecFailed` payload from a spawn-time `io::Error`.
fn exec_failed_from_io_error(err: &std::io::Error, cmd: &str, stage: &str) -> ExecFailed {
    let errno = err.raw_os_error();
    let kind = errno
        .map(classify_spawn_errno)
        .unwrap_or(ExecFailureKind::Other);
    let errno_name = errno.and_then(errno_name).map(str::to_string);
    let message = format!("spawn {cmd:?}: {err}");
    ExecFailed {
        kind,
        errno,
        errno_name,
        message,
        stage: Some(stage.to_string()),
    }
}

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

unsafe extern "C" {
    /// The environment `execvp` passes on. A forked child replaces only its own copy.
    static mut environ: *const *const libc::c_char;
}

/// Bulk flow identity: owning client incarnation and stream id.
pub(crate) type BulkFlowKey = (ClientIncarnation, u32);

/// An active exec session handle for sending input to a running process.
///
/// Output reading is handled by a background task that sends events
/// via the `mpsc` channel provided at spawn time.
#[derive(Debug)]
pub struct ExecSession {
    /// Stable identity for the spawned process registration.
    process_identity: ProcessIdentity,

    /// Owns process status and serializes signals with PID reuse.
    process_manager: Arc<ProcessManager>,

    /// The PTY master fd (only for PTY mode, used for writing and resize).
    pty_master: Option<AsyncFd<OwnedFd>>,

    /// The child's stdin (only for pipe mode).
    stdin: Option<AsyncFd<OwnedFd>>,

    /// Accepted input stays ordered, including EOF, while a pipe or PTY backpressures.
    pending_stdin: VecDeque<PendingStdin>,

    /// Flow-controlled mode state; absent for legacy executions.
    flow: Option<FlowControl>,
    /// Cumulative stdin payload bytes delivered into the child pipe or PTY.
    stdin_consumed: u64,
    /// Whether EOF was accepted; subsequent controlled stdin messages are rejected.
    stdin_eof_received: bool,
    /// Cumulative accepted stdin bytes, including input still awaiting child delivery.
    stdin_received: u64,
    /// Exit code retained until all published output has been acknowledged.
    pending_exit: Option<i32>,
    /// Whether the child is known to have reached its command. Stdin waits for this, so a
    /// command that never starts reports one launch failure instead of a broken pipe first.
    launched: bool,
}

/// Runtime-authorized limits together with the output window and acknowledgement
/// bookkeeping they govern, so flow-controlled and legacy modes cannot mix.
#[derive(Debug)]
struct FlowControl {
    /// Runtime-authorized policy for this execution.
    limits: ExecLimits,
    /// Shared stdout/stderr allowance.
    output_window: Arc<OutputWindow>,
    /// Last consumed offset acknowledged to the host, used to coalesce updates.
    stdin_ack_sent: u64,
}

#[derive(Debug)]
struct PendingStdin {
    /// Accepted stdin payload; an empty payload represents ordered EOF.
    data: Vec<u8>,
    /// Prefix already delivered to the child; the remainder stays queued.
    written: usize,
    /// Legacy transport reservation held until this queued input is released.
    _charge: Option<InputCharge>,
}

/// Output from a session that the agent loop should forward to the host.
pub enum SessionOutput {
    /// The child reached its command. Always precedes the session's output and exit.
    Launched,

    /// The child could not reach its command. No other event follows.
    LaunchFailed(ExecFailed),

    /// Data from stdout (or PTY master).
    Stdout(Vec<u8>),

    /// Data from stderr (pipe mode only).
    Stderr(Vec<u8>),

    /// The process has exited with the given code.
    Exited(i32),

    /// Pre-encoded frame bytes to write directly to the serial output buffer.
    Raw(RawSessionOutput),

    /// Generation-8 raw bulk record whose payload remains separately owned.
    Bulk(BulkSessionOutput),
}

/// One queued session event and the data-budget capacity owned by its buffer.
pub struct SessionOutputEnvelope {
    /// Host attachment generation captured when the producer was created.
    pub generation: u64,
    /// Correlation ID for the session event.
    pub id: u32,

    /// Dual-port range owner captured when the session was created.
    pub incarnation: Option<ClientIncarnation>,

    /// Event consumed by the main serial loop.
    pub output: SessionOutput,

    /// Capacity follows the allocation and is released only after serial output consumes it.
    _permit: Option<tokio::sync::OwnedSemaphorePermit>,

    /// Shared-state accounting released with the dedicated bulk record.
    _pending_bulk: Option<BulkPendingOutput>,
}

/// Bulk-output ownership the main loop publishes and the scheduler enforces.
#[derive(Default)]
struct BulkOwnership {
    /// Epoch advanced whenever scheduler-visible cleanup state changes.
    changed: u64,

    /// Range owners that may still have output written.
    live: HashSet<ClientIncarnation>,

    /// Owner whose complete record the scheduler is writing right now, if any.
    in_flight: Option<ClientIncarnation>,

    /// Disconnects waiting only for their own in-flight record.
    awaiting_write: HashMap<ClientIncarnation, oneshot::Sender<()>>,

    /// Cancelled keys that may still have queued or in-channel output.
    cancelled: HashSet<BulkFlowKey>,

    /// Record counts in the scheduler input channel or per-flow queues.
    pending_output: HashMap<BulkFlowKey, usize>,

    /// Whether the dedicated scheduler has exited.
    closed: bool,
}

/// Shared cleanup state for dedicated bulk output.
#[derive(Clone, Default)]
pub(crate) struct BulkCleanup {
    state: Arc<Mutex<BulkOwnership>>,
    wake: Arc<Notify>,
}

/// Scheduler-visible cleanup state captured after its change epoch advances.
pub(crate) struct BulkCleanupSnapshot {
    /// Epoch represented by this snapshot.
    pub(crate) changed: u64,
    /// Flow keys cancelled since the preceding snapshot.
    pub(crate) cancelled: HashSet<BulkFlowKey>,
    /// Range owners that may still have output written.
    pub(crate) live: HashSet<ClientIncarnation>,
}

/// One record counted in [`BulkOwnership::pending_output`].
struct BulkPendingOutput {
    cleanup: BulkCleanup,
    key: BulkFlowKey,
}

/// Scheduler-lifetime guard that closes shared cleanup state on every exit path.
pub(crate) struct BulkCleanupCloseGuard(BulkCleanup);

/// Lifecycle commands processed ahead of queued dedicated-lane output.
pub enum BulkOutputCommand {
    /// Park after the currently written complete record, retaining all queued source output.
    Park {
        /// Cumulative complete dedicated-lane wire bytes at the cut.
        completion: oneshot::Sender<u64>,
    },
    /// Release the parked source or restored output generation after its thaw reply.
    Resume {
        /// Resolves once ordinary output is eligible again.
        completion: oneshot::Sender<()>,
    },
    /// Discard inherited transfer output before acknowledging restore activation.
    Restore {
        /// New attachment generation; late output from previous generations is discarded.
        generation: u64,
        /// Resolves after the scheduler has crossed the cut.
        completion: oneshot::Sender<()>,
    },
}

/// Capacity reserved before a producer reads or encodes a data-bearing event.
pub struct SessionOutputPermit(tokio::sync::OwnedSemaphorePermit);

/// Cloneable producer for the byte-bounded session output queue.
#[derive(Clone)]
pub struct SessionOutputSender {
    generation: u64,
    control_tx: mpsc::Sender<SessionOutputEnvelope>,
    bulk_tx: Option<mpsc::Sender<SessionOutputEnvelope>>,
    bulk_command_tx: Option<mpsc::Sender<BulkOutputCommand>>,
    bulk_cleanup: Option<BulkCleanup>,
    control_budget: Arc<Semaphore>,
    bulk_budget: Arc<Semaphore>,
    incarnation: Option<ClientIncarnation>,
}

/// Pre-encoded session output plus the accounting metadata known by its producer.
pub struct RawSessionOutput {
    /// Encoded protocol frame bytes.
    pub frame: Vec<u8>,

    /// Activity represented by the frame.
    pub activity: RawActivity,

    /// Session table entry completed by the frame, if any.
    pub completion: Option<RawSessionCompletion>,
}

/// Raw bulk output plus activity metadata known by its producer.
pub struct BulkSessionOutput {
    /// Validated record whose payload is written with the fixed header via `writev`.
    pub record: BulkRecord,

    /// Activity represented by the record.
    pub activity: RawActivity,
}

/// Activity represented by a pre-encoded session frame.
#[derive(Debug, Clone, Copy, Default)]
pub struct RawActivity {
    /// Meaningful guest-to-host protocol messages represented by this update.
    pub guest_messages: usize,

    /// Filesystem bytes moved by this frame.
    pub fs_bytes: usize,

    /// TCP bytes moved by this frame.
    pub tcp_bytes: usize,
}

/// Session table entry completed by a pre-encoded session frame.
#[derive(Debug, Clone, Copy)]
pub enum RawSessionCompletion {
    /// A filesystem read stream completed.
    FsRead,

    /// A filesystem write worker completed.
    FsWrite,

    /// A TCP stream completed.
    Tcp,
}

struct ResolvedUser {
    uid: libc::uid_t,
    gid: libc::gid_t,
    initgroups_user: Option<CString>,
    home_dir: Option<CString>,
}

struct PasswdEntry {
    name: String,
    uid: libc::uid_t,
    gid: libc::gid_t,
    home_dir: Option<String>,
}

struct GroupEntry {
    gid: libc::gid_t,
}

/// Parent side of a child that may still be blocked between fork and exec.
struct PendingLaunch {
    /// Read end of the launch pipe; nonblocking so waiting never occupies the agent loop.
    report: AsyncFd<OwnedFd>,
    /// Command label for the failure message.
    cmd: String,
}

/// Where a child failed before reaching its command.
#[repr(i32)]
enum LaunchStage {
    // Keep the existing "execvp" label for exec and cgroup placement errors.
    Spawn,
    Chdir,
    /// Any pipe-mode failure; these share one label.
    Pipe,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CapUserHeader {
    version: u32,
    pid: libc::c_int,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CapUserData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl RawSessionOutput {
    /// Creates pre-encoded output with activity metadata.
    pub fn new(
        frame: Vec<u8>,
        activity: RawActivity,
        completion: Option<RawSessionCompletion>,
    ) -> Self {
        Self {
            frame,
            activity,
            completion,
        }
    }
}

impl BulkSessionOutput {
    /// Creates a raw bulk output event.
    pub fn new(record: BulkRecord, activity: RawActivity) -> Self {
        Self { record, activity }
    }
}

impl BulkCleanup {
    /// Lock ownership state, recovering from poison: the state is still needed to release
    /// resources. Guest release builds abort on panic; tests need completion after an unwind.
    fn lock(&self) -> MutexGuard<'_, BulkOwnership> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Clear ownership, advance the change epoch and fire every parked disconnect.
    fn reset(&self, closed: bool) {
        let completions = {
            let mut state = self.lock();
            let completions = mem::take(&mut state.awaiting_write)
                .into_values()
                .collect::<Vec<_>>();
            let changed = state.changed.wrapping_add(1);
            *state = BulkOwnership {
                changed,
                closed,
                ..BulkOwnership::default()
            };
            completions
        };

        for completion in completions {
            let _ = completion.send(());
        }
    }

    /// Close shared cleanup state when the scheduler leaves its task.
    pub(crate) fn close_guard(&self) -> BulkCleanupCloseGuard {
        BulkCleanupCloseGuard(self.clone())
    }

    /// Publish one range owner to the dedicated scheduler.
    pub(crate) fn connect(&self, incarnation: ClientIncarnation) {
        let mut state = self.lock();
        if !state.closed && state.live.insert(incarnation) {
            state.changed = state.changed.wrapping_add(1);
        }
        drop(state);

        self.wake.notify_one();
    }

    /// Mark one cancelled producer only when output can still be pending.
    pub(crate) fn cancel_flow(
        &self,
        incarnation: ClientIncarnation,
        id: u32,
        producer_was_live: bool,
    ) {
        if relay_client_slot(id).is_none() {
            return;
        }

        let key = (incarnation, id);
        let mut state = self.lock();
        if !state.closed
            && (producer_was_live || state.pending_output.contains_key(&key))
            && state.cancelled.insert(key)
        {
            state.changed = state.changed.wrapping_add(1);
        }
        drop(state);

        self.wake.notify_one();
    }

    /// Remove one range owner and wait only for that owner's in-flight record.
    pub(crate) fn drop_incarnation(&self, incarnation: ClientIncarnation) -> oneshot::Receiver<()> {
        let (completion, completed) = oneshot::channel();
        let mut immediate = None;
        let mut state = self.lock();
        state.live.remove(&incarnation);
        state.changed = state.changed.wrapping_add(1);
        if state.closed || state.in_flight != Some(incarnation) {
            immediate = Some(completion);
        } else {
            state.awaiting_write.insert(incarnation, completion);
        }
        drop(state);

        if let Some(completion) = immediate {
            let _ = completion.send(());
        }
        self.wake.notify_one();
        completed
    }

    /// Snapshot cleanup requests and owners only after scheduler-visible state changes.
    pub(crate) fn snapshot_if_changed(&self, observed: Option<u64>) -> Option<BulkCleanupSnapshot> {
        let mut state = self.lock();
        if observed == Some(state.changed) {
            return None;
        }

        Some(BulkCleanupSnapshot {
            changed: state.changed,
            cancelled: mem::take(&mut state.cancelled),
            live: state.live.clone(),
        })
    }

    /// Claim one complete record write if its owner is still live.
    pub(crate) fn start_write(&self, incarnation: ClientIncarnation) -> bool {
        let mut state = self.lock();
        if state.closed || !state.live.contains(&incarnation) {
            return false;
        }
        state.in_flight = Some(incarnation);
        true
    }

    /// Complete one record write and release the matching disconnect, if any.
    pub(crate) fn finish_write(&self, incarnation: ClientIncarnation) {
        let mut completion = None;
        let mut state = self.lock();
        if state.in_flight == Some(incarnation) {
            state.in_flight = None;
            completion = state.awaiting_write.remove(&incarnation);
        }
        drop(state);

        if let Some(completion) = completion {
            let _ = completion.send(());
        }
    }

    /// Fire parked disconnects and clear ownership at a restore cut.
    pub(crate) fn restore(&self) {
        self.reset(false);
    }

    /// Close the scheduler state and fire every parked disconnect.
    pub(crate) fn close(&self) {
        self.reset(true);
        self.wake.notify_waiters();
    }

    /// Wait until ownership cleanup may have changed.
    pub(crate) async fn notified(&self) {
        self.wake.notified().await;
    }

    /// Count one record until the scheduler writes or discards it.
    fn register_output(&self, key: BulkFlowKey) -> BulkPendingOutput {
        let mut state = self.lock();
        let count = state.pending_output.entry(key).or_default();
        *count = count.saturating_add(1);
        drop(state);

        BulkPendingOutput {
            cleanup: self.clone(),
            key,
        }
    }

    /// Release one record from shared pending-output accounting.
    fn output_finished(&self, key: BulkFlowKey) {
        let mut state = self.lock();
        let Some(count) = state.pending_output.get_mut(&key) else {
            return;
        };
        *count -= 1;
        if *count == 0 {
            state.pending_output.remove(&key);
        }
    }

    /// Return allocated cancellation and pending-output key counts.
    #[cfg(test)]
    pub(crate) fn pending_counts(&self) -> (usize, usize) {
        let state = self.lock();
        (state.cancelled.len(), state.pending_output.len())
    }
}

impl SessionOutput {
    /// Bytes retained by this event that count against bulk output capacity.
    fn budget_bytes(&self) -> usize {
        let allocation = match self {
            Self::Stdout(data) | Self::Stderr(data) => data.capacity(),
            Self::Bulk(output) => output.record.payload.len(),
            Self::Raw(output)
                if output.activity.fs_bytes != 0 || output.activity.tcp_bytes != 0 =>
            {
                output.frame.capacity()
            }
            Self::Launched | Self::LaunchFailed(_) | Self::Exited(_) | Self::Raw(_) => 0,
        };

        allocation
            .checked_add(SESSION_OUTPUT_BUDGET_GRANULE - 1)
            .map(|bytes| bytes / SESSION_OUTPUT_BUDGET_GRANULE * SESSION_OUTPUT_BUDGET_GRANULE)
            .unwrap_or(usize::MAX)
    }
}

impl SessionOutputSender {
    /// Create one ordered queue with a separate byte budget for data-bearing events.
    pub fn channel() -> (Self, mpsc::Receiver<SessionOutputEnvelope>) {
        let (tx, rx) = mpsc::channel(SESSION_OUTPUT_ITEM_CAPACITY);
        let budget = Arc::new(Semaphore::new(SESSION_OUTPUT_BYTE_CAPACITY));
        (
            Self {
                generation: 0,
                control_tx: tx,
                bulk_tx: None,
                bulk_command_tx: None,
                bulk_cleanup: None,
                control_budget: Arc::clone(&budget),
                bulk_budget: budget,
                incarnation: None,
            },
            rx,
        )
    }

    /// Create independently bounded control and raw-bulk producer queues.
    pub fn split_channel() -> (
        Self,
        mpsc::Receiver<SessionOutputEnvelope>,
        mpsc::Receiver<SessionOutputEnvelope>,
        mpsc::Receiver<BulkOutputCommand>,
    ) {
        let (control_tx, control_rx) = mpsc::channel(SESSION_OUTPUT_ITEM_CAPACITY);
        let (bulk_tx, bulk_rx) = mpsc::channel(SESSION_BULK_OUTPUT_ITEM_CAPACITY);
        let (bulk_command_tx, bulk_command_rx) = mpsc::channel(SESSION_BULK_COMMAND_CAPACITY);
        let bulk_cleanup = BulkCleanup::default();
        (
            Self {
                generation: 0,
                control_tx,
                bulk_tx: Some(bulk_tx),
                bulk_command_tx: Some(bulk_command_tx),
                bulk_cleanup: Some(bulk_cleanup),
                control_budget: Arc::new(Semaphore::new(SESSION_OUTPUT_BYTE_CAPACITY)),
                bulk_budget: Arc::new(Semaphore::new(SESSION_OUTPUT_BYTE_CAPACITY)),
                incarnation: None,
            },
            control_rx,
            bulk_rx,
            bulk_command_rx,
        )
    }

    /// Scope future producer events to the client incarnation that opened their session.
    pub fn with_incarnation(&self, incarnation: Option<ClientIncarnation>) -> Self {
        Self {
            generation: self.generation,
            control_tx: self.control_tx.clone(),
            bulk_tx: self.bulk_tx.clone(),
            bulk_command_tx: self.bulk_command_tx.clone(),
            bulk_cleanup: self.bulk_cleanup.clone(),
            control_budget: Arc::clone(&self.control_budget),
            bulk_budget: Arc::clone(&self.bulk_budget),
            incarnation,
        }
    }

    /// Current local attachment generation, independent of the wire protocol version.
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    /// Shared cleanup state for the dedicated scheduler, when enabled.
    pub(crate) fn bulk_cleanup(&self) -> Option<BulkCleanup> {
        self.bulk_cleanup.clone()
    }

    /// Publish one relay range owner to the dedicated scheduler.
    pub(crate) fn connect_bulk_incarnation(&self, incarnation: ClientIncarnation) {
        if let Some(cleanup) = &self.bulk_cleanup {
            cleanup.connect(incarnation);
        }
    }

    pub(crate) async fn park_bulk_output(&self) -> Result<u64, &'static str> {
        let Some(commands) = &self.bulk_command_tx else {
            return Ok(0);
        };
        let (completion, completed) = oneshot::channel();
        commands
            .send(BulkOutputCommand::Park { completion })
            .await
            .map_err(|_| "bulk scheduler closed while parking")?;
        completed.await.map_err(|_| "bulk output park failed")
    }

    pub(crate) async fn resume_bulk_output(&self) -> Result<(), &'static str> {
        let Some(commands) = &self.bulk_command_tx else {
            return Ok(());
        };
        let (completion, completed) = oneshot::channel();
        commands
            .send(BulkOutputCommand::Resume { completion })
            .await
            .map_err(|_| "bulk scheduler closed while resuming")?;
        completed.await.map_err(|_| "bulk output resume failed")
    }

    /// Change only the root sender. Existing producers keep their old generation while they
    /// drain inherited pipes, so their output can never complete a new client's correlation.
    pub(crate) async fn restore_generation(&mut self) -> Result<(), &'static str> {
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or("attachment generation exhausted")?;
        if let Some(commands) = &self.bulk_command_tx {
            let (completion, completed) = oneshot::channel();
            commands
                .send(BulkOutputCommand::Restore {
                    generation: self.generation,
                    completion,
                })
                .await
                .map_err(|_| "bulk scheduler closed during restore")?;
            completed
                .await
                .map_err(|_| "bulk scheduler restore barrier failed")?;
        }
        Ok(())
    }

    /// Restore one ordered producer queue after boot selected combined mode.
    pub fn disable_bulk_scheduler(&mut self) {
        // Combined mode has no cross-lane merger. Raw records, finish markers, and terminal output
        // must therefore enter one FIFO before sharing the physical console stream.
        self.bulk_tx = None;
        self.bulk_command_tx = None;
        self.bulk_cleanup = None;
    }

    /// Publish a purge for one operation without awaiting bulk-port progress.
    pub fn drop_bulk_flow(&self, id: u32, producer_was_live: bool) {
        let Some(incarnation) = self.incarnation else {
            return;
        };
        let Some(cleanup) = &self.bulk_cleanup else {
            return;
        };
        cleanup.cancel_flow(incarnation, id, producer_was_live);
    }

    /// Publish a purge for a disconnected range owner.
    ///
    /// The receiver resolves once no record of that owner is being written. Combined mode has
    /// no dedicated scheduler and returns `None`.
    pub fn drop_bulk_incarnation(
        &self,
        incarnation: ClientIncarnation,
    ) -> Option<oneshot::Receiver<()>> {
        let Some(cleanup) = &self.bulk_cleanup else {
            return None;
        };
        Some(cleanup.drop_incarnation(incarnation))
    }

    /// Queue an event after its retained allocation has acquired aggregate capacity.
    pub async fn send(&self, id: u32, output: SessionOutput) -> bool {
        let budget_bytes = output.budget_bytes();
        let permit = if matches!(&output, SessionOutput::Bulk(_)) {
            self.reserve_bulk(budget_bytes).await
        } else {
            self.reserve(budget_bytes).await
        };
        let Some(permit) = permit else {
            eprintln!("agentd session output {id} exceeds byte budget: {budget_bytes} bytes");
            return false;
        };

        self.send_reserved(id, output, permit).await
    }

    /// Reserve capacity before reading or encoding up to `max_bytes` of output.
    pub async fn reserve(&self, max_bytes: usize) -> Option<SessionOutputPermit> {
        self.reserve_from(&self.control_budget, max_bytes).await
    }

    /// Reserve capacity from the raw-bulk budget before allocating a record payload.
    pub async fn reserve_bulk(&self, max_bytes: usize) -> Option<SessionOutputPermit> {
        self.reserve_from(&self.bulk_budget, max_bytes).await
    }

    async fn reserve_from(
        &self,
        budget: &Arc<Semaphore>,
        max_bytes: usize,
    ) -> Option<SessionOutputPermit> {
        let budget_bytes = max_bytes.checked_add(SESSION_OUTPUT_BUDGET_GRANULE - 1)?
            / SESSION_OUTPUT_BUDGET_GRANULE
            * SESSION_OUTPUT_BUDGET_GRANULE;
        if budget_bytes > SESSION_OUTPUT_BYTE_CAPACITY {
            return None;
        }
        let permit_count = u32::try_from(budget_bytes).ok()?;
        Arc::clone(budget)
            .acquire_many_owned(permit_count)
            .await
            .ok()
            .map(SessionOutputPermit)
    }

    /// Queue output using capacity obtained before the producer created its allocation.
    pub async fn send_reserved(
        &self,
        id: u32,
        output: SessionOutput,
        permit: SessionOutputPermit,
    ) -> bool {
        let charged = output.budget_bytes();
        if charged > permit.0.num_permits() {
            eprintln!(
                "agentd session output {id} exceeded its reservation: {charged} > {} bytes",
                permit.0.num_permits()
            );
            return false;
        }

        let is_bulk = matches!(&output, SessionOutput::Bulk(_));
        let tx = if is_bulk {
            self.bulk_tx.as_ref().unwrap_or(&self.control_tx)
        } else {
            &self.control_tx
        };
        let pending_bulk = if is_bulk {
            self.bulk_cleanup
                .as_ref()
                .zip(self.incarnation)
                .map(|(cleanup, incarnation)| cleanup.register_output((incarnation, id)))
        } else {
            None
        };
        tx.send(SessionOutputEnvelope {
            generation: self.generation,
            id,
            incarnation: self.incarnation,
            output,
            _permit: (charged != 0).then_some(permit.0),
            _pending_bulk: pending_bulk,
        })
        .await
        .is_ok()
    }
}

impl RawActivity {
    /// A guest-to-host frame with no byte counter.
    pub fn guest_message() -> Self {
        Self {
            guest_messages: 1,
            ..Self::default()
        }
    }

    /// A guest-to-host filesystem data frame.
    pub fn fs_bytes(len: usize) -> Self {
        Self {
            guest_messages: 1,
            fs_bytes: len,
            tcp_bytes: 0,
        }
    }

    /// A guest-to-host TCP data frame.
    pub fn tcp_bytes(len: usize) -> Self {
        Self {
            guest_messages: 1,
            fs_bytes: 0,
            tcp_bytes: len,
        }
    }
}

impl ExecSession {
    /// Spawns a new exec session.
    ///
    /// If `req.tty` is true, uses a PTY. Otherwise, uses piped stdin/stdout/stderr.
    /// A background task is spawned to read output and send events via `tx`.
    ///
    /// Returns as soon as the child is forked and tracked. Entering its working directory and
    /// loading its command can block for as long as a mount is stalled, so the background task
    /// reports the result as [`SessionOutput::Launched`] or [`SessionOutput::LaunchFailed`].
    /// The child does not inherit the variables named in `removed_env`; the
    /// request's own entries and `HOME` are set afterwards.
    #[allow(clippy::too_many_arguments)] // Forwards every launch input to the selected spawn mode.
    pub(crate) fn spawn(
        id: u32,
        req: &ExecRequest,
        removed_env: &[String],
        tx: SessionOutputSender,
        default_user: Option<&str>,
        security_profile: SecurityProfile,
        workload_placement: Option<WorkloadPlacement>,
        policy: Option<ExecLimits>,
    ) -> AgentdResult<Self> {
        let process_manager = ProcessManager::get()?;
        if req.tty {
            Self::spawn_pty(
                id,
                req,
                removed_env,
                tx,
                default_user,
                security_profile,
                &process_manager,
                workload_placement,
                policy,
            )
        } else {
            Self::spawn_pipe(
                id,
                req,
                removed_env,
                tx,
                default_user,
                security_profile,
                &process_manager,
                workload_placement,
                policy,
            )
        }
    }

    /// Retain execution admission until the last unread output is acknowledged.
    pub(crate) fn finish(&mut self, code: i32) -> Option<i32> {
        self.pending_exit = Some(code);
        self.take_completed_exit()
    }

    pub(crate) fn take_completed_exit(&mut self) -> Option<i32> {
        if self
            .flow
            .as_ref()
            .is_none_or(|flow| flow.output_window.is_drained())
        {
            self.pending_exit.take()
        } else {
            None
        }
    }

    /// Return output capacity without waiting for the output reader.
    pub(crate) fn acknowledge_output(&self, consumed: u64) -> AgentdResult<()> {
        if let Some(flow) = &self.flow {
            flow.output_window.acknowledge(consumed)?;
        }
        Ok(())
    }

    /// Runtime-authorized limits when this session is flow controlled.
    fn limits(&self) -> Option<ExecLimits> {
        self.flow.as_ref().map(|flow| flow.limits)
    }

    pub(crate) fn take_stdin_ack(&mut self) -> Option<u64> {
        if let Some(flow) = &mut self.flow
            && self.stdin_consumed != flow.stdin_ack_sent
        {
            flow.stdin_ack_sent = self.stdin_consumed;
            Some(self.stdin_consumed)
        } else {
            None
        }
    }

    /// Release stdin held while the child was still launching.
    pub(crate) fn mark_launched(&mut self) {
        self.launched = true;
    }

    /// Returns the PID of the spawned process (as u32 for the protocol).
    pub fn pid(&self) -> u32 {
        self.process_identity.pid() as u32
    }

    /// Writes data to the process's stdin (or PTY master).
    pub async fn write_stdin(&self, data: &[u8]) -> AgentdResult<()> {
        let mut written = 0;
        while written < data.len() {
            let count =
                std::future::poll_fn(|cx| self.poll_write_stdin(cx, &data[written..])).await?;
            if count == 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::WriteZero).into());
            }
            written += count;
        }
        Ok(())
    }

    /// Try the common writable-stdin path without a copy, task hop, or readiness registration.
    pub(crate) fn try_write_stdin(&self, data: &[u8]) -> std::io::Result<usize> {
        match self.pty_master.as_ref().or(self.stdin.as_ref()) {
            Some(input) => write_nonblocking_fd(input.as_raw_fd(), data),
            None => Ok(data.len()),
        }
    }

    /// Poll a previously blocked input without preventing the agent from reading lifecycle frames.
    pub(crate) fn poll_write_stdin(
        &self,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let Some(input) = self.pty_master.as_ref().or(self.stdin.as_ref()) else {
            return Poll::Ready(Ok(data.len()));
        };
        loop {
            let mut ready = std::task::ready!(input.poll_write_ready(cx))?;
            match ready.try_io(|inner| write_nonblocking_fd(inner.as_raw_fd(), data)) {
                Ok(result) => return Poll::Ready(result),
                Err(_would_block) => continue,
            }
        }
    }

    /// Retain admitted stdin under the execution allowance. Coalesce small writes so message
    /// metadata cannot grow independently of payload; legacy sessions retain transport charges.
    pub(crate) fn enqueue_stdin(
        &mut self,
        data: Vec<u8>,
        charge: Option<InputCharge>,
    ) -> std::io::Result<()> {
        if let Some(limits) = self.limits() {
            if self.stdin_eof_received {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "stdin after EOF",
                ));
            }
            let received = self
                .stdin_received
                .checked_add(data.len() as u64)
                .ok_or_else(|| std::io::Error::other("stdin byte counter overflow"))?;
            if data.len() > limits.stdin_chunk_size as usize
                || received - self.stdin_consumed > u64::from(limits.input_limit)
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "stdin exceeds sandbox execution policy",
                ));
            }
            self.stdin_received = received;
            self.stdin_eof_received = data.is_empty();
        }
        // The execution reservation now owns this data. Return the transient forwarding charge
        // immediately rather than making unrelated traffic wait for the child's pipe.
        let charge = if self.flow.is_some() {
            drop(charge);
            None
        } else {
            charge
        };
        let mut written = 0;
        if self.launched && self.pending_stdin.is_empty() {
            if data.is_empty() {
                self.close_stdin();
                return Ok(());
            }
            match self.try_write_stdin(&data) {
                Ok(count) if count == data.len() => {
                    self.stdin_consumed += count as u64;
                    return Ok(());
                }
                Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
                Ok(count) => {
                    self.stdin_consumed += count as u64;
                    written = count;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
        }
        if let Some(limits) = self.limits()
            && !data.is_empty()
            && let Some(tail) = self.pending_stdin.back_mut()
            && !tail.data.is_empty()
            && tail.data.len() + data.len() <= limits.stdin_chunk_size as usize
        {
            tail.data.extend_from_slice(&data);
        } else {
            self.pending_stdin.push_back(PendingStdin {
                data,
                written,
                _charge: charge,
            });
        }
        Ok(())
    }

    pub(crate) fn has_pending_stdin(&self) -> bool {
        !self.pending_stdin.is_empty()
    }

    /// The restored process no longer has a host-side stdin owner. Drain everything accepted
    /// before the cut, then close pipe input. A PTY has no separate write half to close safely.
    pub(crate) fn detach_stdin(&mut self) {
        if let Some(flow) = self.flow.take() {
            flow.output_window.detach();
        }
        if self.stdin.is_none() {
            return;
        }
        if self.pending_stdin.is_empty() {
            self.close_stdin();
        } else if !self
            .pending_stdin
            .iter()
            .any(|pending| pending.data.is_empty())
        {
            // At most one marker per already-admitted nonempty queue: detachment cannot create
            // an unbounded stream of uncharged empty messages.
            self.pending_stdin.push_back(PendingStdin {
                data: Vec::new(),
                written: 0,
                _charge: None,
            });
        }
    }

    /// Consume one bounded turn without losing a partial-write cursor when a lifecycle event
    /// cancels this poll. Restored detached sessions use the same path for accepted input only.
    pub(crate) fn poll_pending_stdin(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if !self.launched {
            return Poll::Pending;
        }
        let mut progressed = false;
        for _ in 0..16 {
            let Some(pending) = self.pending_stdin.front() else {
                break;
            };
            if pending.data.is_empty() {
                self.close_stdin();
                self.pending_stdin.pop_front();
                progressed = true;
                continue;
            }
            match self.poll_write_stdin(cx, &pending.data[pending.written..]) {
                Poll::Ready(Ok(0)) => {
                    self.pending_stdin.pop_front();
                    return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into()));
                }
                Poll::Ready(Ok(count)) => {
                    let pending = self
                        .pending_stdin
                        .front_mut()
                        .expect("polled pending input");
                    pending.written += count;
                    self.stdin_consumed += count as u64;
                    if pending.written == pending.data.len() {
                        self.pending_stdin.pop_front();
                    }
                    progressed = true;
                }
                Poll::Ready(Err(error)) => {
                    self.pending_stdin.pop_front();
                    return Poll::Ready(Err(error));
                }
                Poll::Pending => break,
            }
        }
        if progressed {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }

    /// Resizes the PTY (only applicable for TTY sessions).
    pub fn resize(&self, rows: u16, cols: u16) -> AgentdResult<()> {
        if let Some(ref master) = self.pty_master {
            let ws = libc::winsize {
                ws_row: rows,
                ws_col: cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            let ret = unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &ws) };
            if ret < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
        }
        Ok(())
    }

    /// Sends a signal to the spawned process and everything it started.
    ///
    /// The child is made a session leader at spawn (both pipe and PTY modes),
    /// so signalling the negative pid reaches its whole process group. A bare
    /// kill(pid) here leaked orphans: killing `sh -c "job &"` took out the
    /// shell while its backgrounded children survived reparented to init,
    /// silently accumulating load in the guest.
    pub fn send_signal(&self, signum: i32) -> AgentdResult<()> {
        let sig = Signal::try_from(signum)
            .map_err(|e| AgentdError::ExecSession(format!("invalid signal {signum}: {e}")))?;
        self.process_manager
            .signal_process_group(self.process_identity, sig as i32)
    }

    /// Closes the process's stdin.
    ///
    /// For pipe mode, drops the `ChildStdin` handle which closes the fd.
    /// For PTY mode, this is a no-op (the PTY master stays open for output).
    pub fn close_stdin(&mut self) {
        self.stdin.take();
    }
}

impl ExecSession {
    /// Spawns a process with a PTY.
    #[allow(clippy::too_many_arguments)] // Keep both spawn modes explicit about their launch inputs.
    fn spawn_pty(
        id: u32,
        req: &ExecRequest,
        removed_env: &[String],
        tx: SessionOutputSender,
        default_user: Option<&str>,
        security_profile: SecurityProfile,
        process_manager: &Arc<ProcessManager>,
        workload_placement: Option<WorkloadPlacement>,
        policy: Option<ExecLimits>,
    ) -> AgentdResult<Self> {
        let output_window = OutputWindow::new(policy.map(|p| p.output_limit))?;
        let pty = pty::openpty(None, None)?;
        let (launch, launch_report) = new_launch_pipe(&req.cmd)?;
        // Closing the write end wakes the PTY reader without signalling any process.
        // Allocate before fork so failure cannot strand an already-started command.
        let exit_pipe = pipe2(OFlag::O_CLOEXEC)?;

        // Set initial window size.
        let ws = libc::winsize {
            ws_row: req.rows,
            ws_col: req.cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let ret = unsafe { libc::ioctl(pty.master.as_raw_fd(), libc::TIOCSWINSZ, &ws) };
        if ret < 0 {
            return Err(std::io::Error::last_os_error().into());
        }

        let slave_fd = pty.slave.as_raw_fd();

        // Pre-build all strings before fork to avoid allocating in the child.
        let c_cmd = CString::new(req.cmd.as_str())
            .map_err(|e| AgentdError::ExecSession(format!("invalid command: {e}")))?;
        let mut c_args: Vec<CString> = vec![c_cmd.clone()];
        for arg in &req.args {
            c_args.push(
                CString::new(arg.as_str())
                    .map_err(|e| AgentdError::ExecSession(format!("invalid arg: {e}")))?,
            );
        }

        // Build argv pointer array (null-terminated).
        let argv_ptrs: Vec<*const libc::c_char> = c_args
            .iter()
            .map(|s| s.as_ptr())
            .chain(iter::once(ptr::null()))
            .collect();

        // Pre-build cwd CString.
        let c_cwd = req
            .cwd
            .as_ref()
            .map(|dir| CString::new(dir.as_str()))
            .transpose()
            .map_err(|e| AgentdError::ExecSession(format!("invalid cwd: {e}")))?;

        let resolved_user = resolve_requested_user(req, default_user)?;
        let default_home = default_home_dir(req, resolved_user.as_ref())?;
        // PTY mode skips entries that cannot be set; pipe mode refuses the launch.
        let requested_env = env_entries(req).filter(|(key, value)| {
            !key.is_empty() && !(key.contains('\0') || value.contains('\0'))
        });
        let c_env = child_environment(requested_env, removed_env, default_home.as_deref())
            .map_err(|e| AgentdError::ExecSession(format!("invalid environment: {e}")))?;
        let envp = null_terminated_ptrs(&c_env);

        // Pre-parse rlimits before fork (no allocations in child).
        let parsed_rlimits = rlimit::to_libc(&req.rlimits);

        // Prepare every parent descriptor before fork so failure cannot strand a child.
        let reader_fd = pty.master.try_clone()?;
        let pty_master = nonblocking_input(pty.master)?;

        // Prevent the central reaper from observing this child before its PID
        // and generation are registered.
        let spawn_guard = process_manager.spawn_guard()?;

        // Fork.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            let io_err = std::io::Error::last_os_error();
            return Err(AgentdError::ExecSpawnFailed(exec_failed_from_io_error(
                &io_err, &req.cmd, "fork",
            )));
        }

        #[allow(unreachable_code)]
        if pid == 0 {
            // Child process — only async-signal-safe operations from here.
            let err_fd = launch_report.as_raw_fd();

            // Create new session.
            if unsafe { libc::setsid() } < 0 {
                unsafe { libc::_exit(1) };
            }

            // Set controlling terminal.
            if unsafe { libc::ioctl(slave_fd, libc::TIOCSCTTY, 0) } < 0 {
                unsafe { libc::_exit(1) };
            }

            // Dup slave to stdin/stdout/stderr.
            unsafe {
                if libc::dup2(slave_fd, 0) < 0 {
                    libc::_exit(1);
                }
                if libc::dup2(slave_fd, 1) < 0 {
                    libc::_exit(1);
                }
                if libc::dup2(slave_fd, 2) < 0 {
                    libc::_exit(1);
                }
                if slave_fd > 2 {
                    libc::close(slave_fd);
                }
            }
            close_inherited_fds(err_fd, workload_placement.as_ref());

            // Join the workload cgroup before any user code can execute. This
            // closes the post-spawn PID-assignment race with checkpoint freeze.
            if let Some(ref placement) = workload_placement
                && placement.place_current().is_err()
            {
                write_exec_error_and_exit(err_fd, last_errno(), LaunchStage::Spawn);
            }

            // Set working directory.
            if let Some(ref dir) = c_cwd
                && unsafe { libc::chdir(dir.as_ptr()) } != 0
            {
                write_exec_error_and_exit(err_fd, last_errno(), LaunchStage::Chdir);
            }

            if apply_exec_security_profile(security_profile).is_err() {
                unsafe { libc::_exit(1) };
            }

            // Group lookup can open /etc/group; finish it before restrictive limits.
            if let Some(ref user) = resolved_user
                && apply_resolved_groups(user).is_err()
            {
                unsafe { libc::_exit(1) };
            }

            // Apply limits while privileged so non-root commands can raise hard limits.
            for (resource, limit) in &parsed_rlimits {
                if unsafe { libc::setrlimit(*resource as _, limit) } != 0 {
                    unsafe { libc::_exit(1) };
                }
            }

            if let Some(ref user) = resolved_user
                && apply_resolved_user(user).is_err()
            {
                unsafe { libc::_exit(1) };
            }

            // execvp — on success this never returns.
            // Replace the environment by pointer: `setenv` takes a lock that another thread may
            // have held at fork, which would hang the child forever.
            unsafe {
                environ = envp.as_ptr();
                libc::execvp(argv_ptrs[0], argv_ptrs.as_ptr());
            }

            // If execvp returns, it failed.
            write_exec_error_and_exit(err_fd, last_errno(), LaunchStage::Spawn);
        }

        // Parent process.
        drop(pty.slave);
        drop(launch_report);
        let exit_watcher = spawn_guard.track(pid)?;
        let process_identity = exit_watcher.identity();

        // Spawn background reader task. It reports the launch before any output.
        let reader_window = output_window.clone();
        let launch_manager = Arc::clone(process_manager);
        tokio::spawn(async move {
            if launch
                .publish(id, &tx, &launch_manager, process_identity)
                .await
            {
                pty_reader_task(
                    id,
                    reader_fd,
                    exit_watcher,
                    exit_pipe,
                    tx,
                    reader_window,
                    policy.map_or(4096, |p| p.output_chunk_size as usize),
                )
                .await;
            }
        });

        Ok(Self {
            process_identity,
            process_manager: Arc::clone(process_manager),
            pty_master: Some(pty_master),
            stdin: None,
            pending_stdin: VecDeque::new(),
            flow: policy
                .zip(output_window)
                .map(|(limits, output_window)| FlowControl {
                    limits,
                    output_window,
                    stdin_ack_sent: 0,
                }),
            stdin_consumed: 0,
            stdin_eof_received: false,
            stdin_received: 0,
            pending_exit: None,
            launched: false,
        })
    }

    /// Spawns a process with piped stdio.
    #[allow(clippy::too_many_arguments)] // Keep both spawn modes explicit about their launch inputs.
    fn spawn_pipe(
        id: u32,
        req: &ExecRequest,
        removed_env: &[String],
        tx: SessionOutputSender,
        default_user: Option<&str>,
        security_profile: SecurityProfile,
        process_manager: &Arc<ProcessManager>,
        workload_placement: Option<WorkloadPlacement>,
        policy: Option<ExecLimits>,
    ) -> AgentdResult<Self> {
        let output_window = OutputWindow::new(policy.map(|p| p.output_limit))?;
        let spawn_failed = |error: &std::io::Error| {
            AgentdError::ExecSpawnFailed(exec_failed_from_io_error(
                error,
                &req.cmd,
                PIPE_LAUNCH_STAGE,
            ))
        };

        let resolved_user = resolve_requested_user(req, default_user)?;
        let default_home = default_home_dir(req, resolved_user.as_ref())?;

        // Pre-build all strings before fork to avoid allocating in the child.
        let c_args = iter::once(&req.cmd)
            .chain(&req.args)
            .map(|arg| CString::new(arg.as_str()).map_err(std::io::Error::from))
            .collect::<std::io::Result<Vec<_>>>()
            .map_err(|error| spawn_failed(&error))?;
        let c_env = child_environment(env_entries(req), removed_env, default_home.as_deref())
            .map_err(|error| spawn_failed(&error))?;
        let c_cwd = req
            .cwd
            .as_ref()
            .map(|dir| CString::new(dir.as_str()).map_err(std::io::Error::from))
            .transpose()
            .map_err(|error| spawn_failed(&error))?;
        let argv = null_terminated_ptrs(&c_args);
        let envp = null_terminated_ptrs(&c_env);

        // Pre-parse rlimits before fork (no allocations in child).
        let parsed_rlimits = rlimit::to_libc(&req.rlimits);

        // Prepare every parent descriptor before fork so failure cannot strand a child.
        let (launch, launch_report) = new_launch_pipe(&req.cmd)?;
        let ((child_stdin, stdin), (stdout, child_stdout), (stderr, child_stderr)) = (|| {
            Ok::<_, std::io::Error>((
                pipe2(OFlag::O_CLOEXEC)?,
                pipe2(OFlag::O_CLOEXEC)?,
                pipe2(OFlag::O_CLOEXEC)?,
            ))
        })()
        .map_err(|error| spawn_failed(&error))?;
        let stdin = nonblocking_input(stdin)?;
        let stdout = tokio::process::ChildStdout::from_std(stdout.into())
            .map_err(|error| spawn_failed(&error))?;
        let stderr = tokio::process::ChildStderr::from_std(stderr.into())
            .map_err(|error| spawn_failed(&error))?;

        // Prevent the central reaper from observing this child before its PID
        // and generation are registered.
        let spawn_guard = process_manager.spawn_guard()?;

        // Fork.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err(spawn_failed(&std::io::Error::last_os_error()));
        }

        if pid == 0 {
            // Child process: every string and pointer array was built before fork.
            let err_fd = launch_report.as_raw_fd();
            let error = (|| {
                for (fd, target) in [(&child_stdin, 0), (&child_stdout, 1), (&child_stderr, 2)] {
                    if unsafe { libc::dup2(fd.as_raw_fd(), target) } < 0 {
                        return std::io::Error::last_os_error();
                    }
                }
                close_inherited_fds(err_fd, workload_placement.as_ref());

                // Join the workload cgroup before any user code can execute. This
                // closes the post-spawn PID-assignment race with checkpoint freeze.
                if let Some(ref placement) = workload_placement
                    && let Err(error) = placement.place_current()
                {
                    return error;
                }
                // Become a session (and process-group) leader so signals sent
                // to the group reach every descendant the command spawns, not
                // just the direct child. The PTY path does the same for its
                // controlling terminal; here it exists purely for group kills.
                if unsafe { libc::setsid() } < 0 {
                    return std::io::Error::last_os_error();
                }
                if let Some(ref dir) = c_cwd
                    && unsafe { libc::chdir(dir.as_ptr()) } != 0
                {
                    return std::io::Error::last_os_error();
                }
                if let Err(error) = reset_child_signals() {
                    return error;
                }
                if let Err(error) = apply_exec_security_profile(security_profile) {
                    return agentd_to_io_error(error);
                }

                // Group lookup must finish before limits can prevent opening /etc/group.
                if let Some(ref user) = resolved_user
                    && let Err(error) = apply_resolved_groups(user)
                {
                    return agentd_to_io_error(error);
                }

                // Apply limits before dropping the privilege needed to raise hard limits.
                for (resource, limit) in &parsed_rlimits {
                    if unsafe { libc::setrlimit(*resource as _, limit) } != 0 {
                        return std::io::Error::last_os_error();
                    }
                }

                if let Some(ref user) = resolved_user
                    && let Err(error) = apply_resolved_user(user)
                {
                    return agentd_to_io_error(error);
                }

                // execvp resolves the command through the child's own PATH. On success this
                // never returns.
                unsafe {
                    environ = envp.as_ptr();
                    libc::execvp(argv[0], argv.as_ptr());
                }
                std::io::Error::last_os_error()
            })();
            write_exec_error_and_exit(
                err_fd,
                error.raw_os_error().unwrap_or(libc::EINVAL),
                LaunchStage::Pipe,
            );
        }

        // Parent process.
        drop((child_stdin, child_stdout, child_stderr, launch_report));
        let exit_watcher = spawn_guard.track(pid)?;
        let process_identity = exit_watcher.identity();

        // Spawn background reader task. It reports the launch before any output.
        let reader_window = output_window.clone();
        let launch_manager = Arc::clone(process_manager);
        tokio::spawn(async move {
            if launch
                .publish(id, &tx, &launch_manager, process_identity)
                .await
            {
                pipe_reader_task(
                    id,
                    Some(stdout),
                    Some(stderr),
                    exit_watcher,
                    tx,
                    reader_window,
                    policy.map_or(4096, |p| p.output_chunk_size as usize),
                )
                .await;
            }
        });

        Ok(Self {
            process_identity,
            process_manager: Arc::clone(process_manager),
            pty_master: None,
            stdin: Some(stdin),
            pending_stdin: VecDeque::new(),
            flow: policy
                .zip(output_window)
                .map(|(limits, output_window)| FlowControl {
                    limits,
                    output_window,
                    stdin_ack_sent: 0,
                }),
            stdin_consumed: 0,
            stdin_eof_received: false,
            stdin_received: 0,
            pending_exit: None,
            launched: false,
        })
    }
}

impl PendingLaunch {
    /// Wait for the child to reach its command and publish the result. Returns whether the
    /// session should go on to produce output and an exit.
    async fn publish(
        self,
        id: u32,
        tx: &SessionOutputSender,
        process_manager: &ProcessManager,
        identity: ProcessIdentity,
    ) -> bool {
        let failure = match self.wait().await {
            Ok(None) if process_manager.has_executed(identity) => {
                return tx.send(id, SessionOutput::Launched).await;
            }
            // The pipe also closes when the child is killed before it reaches the command.
            Ok(None) => exec_failed_from_io_error(
                &std::io::Error::other("terminated before the command started"),
                &self.cmd,
                "launch",
            ),
            Ok(Some((errno, stage))) => {
                let error = std::io::Error::from_raw_os_error(errno);
                match stage {
                    LaunchStage::Spawn => exec_failed_from_io_error(&error, &self.cmd, "execvp"),
                    LaunchStage::Chdir => ExecFailed {
                        kind: ExecFailureKind::BadCwd,
                        ..exec_failed_from_io_error(&error, &self.cmd, "chdir")
                    },
                    LaunchStage::Pipe => {
                        exec_failed_from_io_error(&error, &self.cmd, PIPE_LAUNCH_STAGE)
                    }
                }
            }
            Err(error) => exec_failed_from_io_error(&error, &self.cmd, "launch_report"),
        };
        tx.send(id, SessionOutput::LaunchFailed(failure)).await;
        false
    }

    async fn wait(&self) -> std::io::Result<Option<(i32, LaunchStage)>> {
        loop {
            let mut ready = self.report.readable().await?;
            match ready.try_io(|report| read_exec_error(report.as_raw_fd())) {
                Ok(result) => return result,
                Err(_would_block) => continue,
            }
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Drop for BulkPendingOutput {
    fn drop(&mut self) {
        self.cleanup.output_finished(self.key);
    }
}

impl Drop for BulkCleanupCloseGuard {
    fn drop(&mut self) {
        self.0.close();
    }
}

impl Drop for ExecSession {
    fn drop(&mut self) {
        if let Some(flow) = &self.flow {
            flow.output_window.close();
        }
        // The registration deliberately outlives the direct child so signals
        // can still reach descendants while their output is being drained.
        self.process_manager.release(self.process_identity);
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Create the pipe that reports whether a child reached its command. The write end closes on
/// exec or death, so EOF without a report means success only if the child has executed.
fn new_launch_pipe(cmd: &str) -> AgentdResult<(PendingLaunch, OwnedFd)> {
    let (read_end, write_end) = pipe2(OFlag::O_CLOEXEC)?;
    let pending = PendingLaunch {
        report: nonblocking_input(read_end)?,
        cmd: cmd.to_string(),
    };
    Ok((pending, write_end))
}

/// Split the request's `KEY=VALUE` environment entries, ignoring any without `=`.
fn env_entries(req: &ExecRequest) -> impl Iterator<Item = (&str, &str)> {
    req.env.iter().filter_map(|var| var.split_once('='))
}

/// Build `KEY=VALUE` entries: the inherited environment without `removed_env`, then the
/// `requested` entries and the default `HOME`.
fn child_environment<'a>(
    requested: impl Iterator<Item = (&'a str, &'a str)>,
    removed_env: &[String],
    default_home: Option<&CStr>,
) -> std::io::Result<Vec<CString>> {
    let mut env: BTreeMap<OsString, OsString> = std::env::vars_os().collect();
    for key in removed_env {
        env.remove(OsStr::new(key));
    }
    for (key, value) in requested {
        env.insert(key.into(), value.into());
    }
    if let Some(home) = default_home {
        env.insert("HOME".into(), OsStr::from_bytes(home.to_bytes()).into());
    }
    env.into_iter()
        .map(|(mut entry, value)| {
            entry.push("=");
            entry.push(value);
            CString::new(entry.as_bytes()).map_err(Into::into)
        })
        .collect()
}

/// Borrow `strings` as the null-terminated pointer array expected by exec.
fn null_terminated_ptrs(strings: &[CString]) -> Vec<*const libc::c_char> {
    strings
        .iter()
        .map(|string| string.as_ptr())
        .chain(iter::once(ptr::null()))
        .collect()
}

/// Close every descriptor the child inherited except stdio, its launch report, and its cgroup.
///
/// Close-on-exec is not enough: a child blocked before exec would keep other sessions' stdin,
/// PTY, and exit pipes open, so those sessions would never observe EOF or hangup. Best effort,
/// because a kernel without `close_range` still closes these descriptors on exec.
fn close_inherited_fds(err_fd: RawFd, placement: Option<&WorkloadPlacement>) {
    let cgroup_fd = placement.map_or(err_fd, AsRawFd::as_raw_fd);
    let mut first: libc::c_int = 3;
    for keep in [err_fd.min(cgroup_fd), err_fd.max(cgroup_fd)] {
        if first < keep {
            unsafe { libc::syscall(libc::SYS_close_range, first, keep - 1, 0) };
        }
        first = first.max(keep + 1);
    }
    unsafe {
        libc::syscall(
            libc::SYS_close_range,
            first,
            libc::c_ulong::from(u32::MAX),
            0,
        )
    };
}

/// Give the command an empty signal mask and the default `SIGPIPE` action, which the Rust
/// runtime ignores in agentd itself.
fn reset_child_signals() -> std::io::Result<()> {
    let mut set = MaybeUninit::<libc::sigset_t>::uninit();
    unsafe {
        if libc::sigemptyset(set.as_mut_ptr()) != 0
            || libc::sigprocmask(libc::SIG_SETMASK, set.as_ptr(), ptr::null_mut()) != 0
            || libc::signal(libc::SIGPIPE, libc::SIG_DFL) == libc::SIG_ERR
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

fn last_errno() -> i32 {
    unsafe { *libc::__errno_location() }
}

fn write_exec_error_and_exit(err_fd: RawFd, errno: i32, stage: LaunchStage) -> ! {
    let report = [errno, stage as i32];
    let _ = unsafe { libc::write(err_fd, report.as_ptr().cast(), mem::size_of_val(&report)) };
    unsafe { libc::_exit(127) }
}

/// Decode one complete launch report. `None` means the pipe closed without one.
fn read_exec_error(err_fd: RawFd) -> std::io::Result<Option<(i32, LaunchStage)>> {
    let mut report = [0i32; 2];
    let report_size = mem::size_of_val(&report);
    let n = unsafe { libc::read(err_fd, report.as_mut_ptr().cast(), report_size) };
    if n < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if n == 0 {
        return Ok(None);
    }
    if n as usize != report_size {
        return Err(std::io::Error::other(format!(
            "short exec error report: expected {report_size} bytes, got {n}"
        )));
    }

    let [errno, stage] = report;
    let stage = match stage {
        value if value == LaunchStage::Spawn as i32 => LaunchStage::Spawn,
        value if value == LaunchStage::Chdir as i32 => LaunchStage::Chdir,
        value if value == LaunchStage::Pipe as i32 => LaunchStage::Pipe,
        _ => {
            return Err(std::io::Error::other(format!(
                "unknown exec error stage: {stage}"
            )));
        }
    };

    Ok(Some((errno, stage)))
}

fn apply_exec_security_profile(profile: SecurityProfile) -> AgentdResult<()> {
    match profile {
        SecurityProfile::Default => Ok(()),
        SecurityProfile::Restricted => drop_mount_admin_privileges(),
    }
}

fn drop_mount_admin_privileges() -> AgentdResult<()> {
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }

    let ret = unsafe { libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) };
    if ret != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINVAL) {
            return Err(err.into());
        }
    }

    let mut header = CapUserHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapUserData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];

    if unsafe { libc::syscall(libc::SYS_capget, &mut header, data.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }

    let index = (CAP_SYS_ADMIN / CAP_WORD_BITS) as usize;
    let mask = 1u32 << (CAP_SYS_ADMIN % CAP_WORD_BITS);
    let had_sys_admin = data[index].effective & mask != 0
        || data[index].permitted & mask != 0
        || data[index].inheritable & mask != 0;

    if had_sys_admin {
        data[index].effective &= !mask;
        data[index].permitted &= !mask;
        data[index].inheritable &= !mask;

        if unsafe { libc::syscall(libc::SYS_capset, &mut header, data.as_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }

    let ret = unsafe { libc::prctl(PR_CAPBSET_DROP, CAP_SYS_ADMIN, 0, 0, 0) };
    if ret != 0 {
        let err = std::io::Error::last_os_error();
        let errno = err.raw_os_error();
        // Already-unprivileged callers may also lack CAP_SETPCAP for the bounding-set drop.
        let already_unprivileged = !had_sys_admin && errno == Some(libc::EPERM);
        if errno != Some(libc::EINVAL) && !already_unprivileged {
            return Err(err.into());
        }
    }

    Ok(())
}

pub(crate) fn resolve_default_user(default_user: Option<&str>) -> AgentdResult<(u32, u32)> {
    let Some(spec) = default_user
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return Ok((0, 0));
    };

    let resolved = resolve_user_spec(spec)?;
    Ok((resolved.uid, resolved.gid))
}

/// Like [`resolve_default_user`], plus the supplementary groups exec would apply to that user.
pub(crate) fn resolve_user_groups(user: &str) -> AgentdResult<(u32, u32, Vec<libc::gid_t>)> {
    let resolved = resolve_user_spec(user)?;
    let mut groups = Vec::new();
    if let Some(ref name) = resolved.initgroups_user {
        let mut count: libc::c_int = 32;
        loop {
            groups.resize(count as usize, 0);
            if unsafe {
                libc::getgrouplist(name.as_ptr(), resolved.gid, groups.as_mut_ptr(), &mut count)
            } >= 0
            {
                groups.truncate(count as usize);
                break;
            }
            count = count.max(groups.len() as libc::c_int + 1);
        }
    }
    Ok((resolved.uid, resolved.gid, groups))
}

fn resolve_requested_user(
    req: &ExecRequest,
    default_user: Option<&str>,
) -> AgentdResult<Option<ResolvedUser>> {
    let default_user = default_user
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let requested = req
        .user
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or(default_user);

    requested.map(resolve_user_spec).transpose()
}

fn resolve_user_spec(spec: &str) -> AgentdResult<ResolvedUser> {
    let (user_part, group_part) = match spec.split_once(':') {
        Some((user, group)) => (user.trim(), Some(group.trim())),
        None => (spec.trim(), None),
    };

    if user_part.is_empty() {
        return Err(AgentdError::ExecSession("user spec has empty user".into()));
    }

    let passwd = if let Ok(uid) = parse_id(user_part) {
        lookup_passwd_by_uid(uid)?
    } else {
        lookup_passwd_by_name(user_part)?
            .ok_or_else(|| AgentdError::UserNotFound(user_part.to_owned()))?
            .into()
    };

    let (uid, passwd_entry) = match passwd {
        ResolvedUserLookup::Known(entry) => (entry.uid, Some(entry)),
        ResolvedUserLookup::Numeric(uid) => (uid, None),
    };

    let gid = match group_part {
        Some("") => {
            return Err(AgentdError::ExecSession("user spec has empty group".into()));
        }
        Some(group) => resolve_group_spec(group)?,
        None => passwd_entry
            .as_ref()
            .map(|entry| entry.gid)
            .unwrap_or_else(|| unsafe { libc::getgid() }),
    };

    let initgroups_user = passwd_entry
        .as_ref()
        .map(|entry| CString::new(entry.name.as_str()))
        .transpose()
        .map_err(|e| AgentdError::ExecSession(format!("invalid guest user name: {e}")))?;

    Ok(ResolvedUser {
        uid,
        gid,
        initgroups_user,
        home_dir: passwd_entry
            .as_ref()
            .and_then(|entry| entry.home_dir.as_deref())
            .map(CString::new)
            .transpose()
            .map_err(|e| AgentdError::ExecSession(format!("invalid guest home directory: {e}")))?,
    })
}

enum ResolvedUserLookup {
    Known(PasswdEntry),
    Numeric(libc::uid_t),
}

impl From<PasswdEntry> for ResolvedUserLookup {
    fn from(value: PasswdEntry) -> Self {
        Self::Known(value)
    }
}

fn resolve_group_spec(spec: &str) -> AgentdResult<libc::gid_t> {
    if let Ok(gid) = parse_id(spec) {
        return Ok(gid);
    }

    lookup_group_by_name(spec)?
        .map(|entry| entry.gid)
        .ok_or_else(|| AgentdError::GroupNotFound(spec.to_owned()))
}

fn parse_id(value: &str) -> Result<u32, std::num::ParseIntError> {
    value.parse::<u32>()
}

fn lookup_passwd_by_name(name: &str) -> AgentdResult<Option<PasswdEntry>> {
    let name = CString::new(name)
        .map_err(|e| AgentdError::ExecSession(format!("invalid guest user name: {e}")))?;
    let mut pwd = MaybeUninit::<libc::passwd>::uninit();
    let mut result = ptr::null_mut();
    let mut buf = vec![0u8; lookup_buffer_len()];
    let rc = unsafe {
        libc::getpwnam_r(
            name.as_ptr(),
            pwd.as_mut_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut result,
        )
    };
    if rc != 0 && !is_missing_entry_error(rc) {
        return Err(AgentdError::ExecSession(format!(
            "failed to resolve guest user {name:?}: {}",
            std::io::Error::from_raw_os_error(rc)
        )));
    }
    if rc != 0 || result.is_null() {
        return Ok(None);
    }

    let pwd = unsafe { pwd.assume_init() };
    let name = unsafe { CStr::from_ptr(pwd.pw_name) }
        .to_string_lossy()
        .into_owned();
    let home_dir = unsafe { CStr::from_ptr(pwd.pw_dir) }
        .to_string_lossy()
        .into_owned();
    Ok(Some(PasswdEntry {
        name,
        uid: pwd.pw_uid,
        gid: pwd.pw_gid,
        home_dir: (!home_dir.is_empty()).then_some(home_dir),
    }))
}

fn lookup_passwd_by_uid(uid: libc::uid_t) -> AgentdResult<ResolvedUserLookup> {
    let mut pwd = MaybeUninit::<libc::passwd>::uninit();
    let mut result = ptr::null_mut();
    let mut buf = vec![0u8; lookup_buffer_len()];
    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            pwd.as_mut_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut result,
        )
    };
    if rc != 0 && !is_missing_entry_error(rc) {
        return Err(AgentdError::ExecSession(format!(
            "failed to resolve guest uid {uid}: {}",
            std::io::Error::from_raw_os_error(rc)
        )));
    }
    if rc != 0 || result.is_null() {
        return Ok(ResolvedUserLookup::Numeric(uid));
    }

    let pwd = unsafe { pwd.assume_init() };
    let name = unsafe { CStr::from_ptr(pwd.pw_name) }
        .to_string_lossy()
        .into_owned();
    let home_dir = unsafe { CStr::from_ptr(pwd.pw_dir) }
        .to_string_lossy()
        .into_owned();
    Ok(ResolvedUserLookup::Known(PasswdEntry {
        name,
        uid: pwd.pw_uid,
        gid: pwd.pw_gid,
        home_dir: (!home_dir.is_empty()).then_some(home_dir),
    }))
}

fn lookup_group_by_name(name: &str) -> AgentdResult<Option<GroupEntry>> {
    let name = CString::new(name)
        .map_err(|e| AgentdError::ExecSession(format!("invalid guest group name: {e}")))?;
    let mut grp = MaybeUninit::<libc::group>::uninit();
    let mut result = ptr::null_mut();
    let mut buf = vec![0u8; lookup_buffer_len()];
    let rc = unsafe {
        libc::getgrnam_r(
            name.as_ptr(),
            grp.as_mut_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut result,
        )
    };
    if rc != 0 && !is_missing_entry_error(rc) {
        return Err(AgentdError::ExecSession(format!(
            "failed to resolve guest group {name:?}: {}",
            std::io::Error::from_raw_os_error(rc)
        )));
    }
    if rc != 0 || result.is_null() {
        return Ok(None);
    }

    let grp = unsafe { grp.assume_init() };
    Ok(Some(GroupEntry { gid: grp.gr_gid }))
}

/// Whether a `getpw*_r` or `getgr*_r` result means the entry does not exist.
///
/// POSIX allows these errors for a missing entry. musl returns `ENOENT` when the image has no
/// `/etc/passwd` or `/etc/group`, which is normal for images built from scratch.
fn is_missing_entry_error(rc: libc::c_int) -> bool {
    matches!(rc, libc::ENOENT | libc::ESRCH | libc::EBADF | libc::EPERM)
}

fn lookup_buffer_len() -> usize {
    let size = unsafe { libc::sysconf(libc::_SC_GETPW_R_SIZE_MAX) };
    if size > 0 { size as usize } else { 16 * 1024 }
}

fn apply_resolved_groups(user: &ResolvedUser) -> AgentdResult<()> {
    if let Some(ref name) = user.initgroups_user {
        if unsafe { libc::initgroups(name.as_ptr(), user.gid) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    } else if unsafe { libc::setgroups(0, ptr::null()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }

    Ok(())
}

fn apply_resolved_user(user: &ResolvedUser) -> AgentdResult<()> {
    if unsafe { libc::setgid(user.gid) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    if unsafe { libc::setuid(user.uid) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }

    Ok(())
}

fn default_home_dir(
    req: &ExecRequest,
    user: Option<&ResolvedUser>,
) -> AgentdResult<Option<CString>> {
    if env_contains_key(&req.env, "HOME") {
        return Ok(None);
    }

    if let Some(user) = user {
        return Ok(user.home_dir.clone());
    }

    Ok(resolve_user_spec(DEFAULT_USER_SPEC)?.home_dir)
}

/// Whether `env`, a list of `KEY=VALUE` entries, sets `key`.
pub(crate) fn env_contains_key(env: &[String], key: &str) -> bool {
    env.iter().any(|entry| {
        entry
            .split_once('=')
            .map(|(entry_key, _)| entry_key == key)
            .unwrap_or(false)
    })
}

fn agentd_to_io_error(err: AgentdError) -> std::io::Error {
    std::io::Error::other(err.to_string())
}

/// Keep one owned descriptor across readiness waits; cancellation cannot leave a blocking task
/// writing through a borrowed fd after its session has been removed or restored.
fn nonblocking_input(fd: OwnedFd) -> std::io::Result<AsyncFd<OwnedFd>> {
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if flags < 0
        || unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
    {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: OwnedFd keeps the descriptor open and unchanged until AsyncFd drops it.
    unsafe { AsyncFd::register(fd) }.map_err(Into::into)
}

fn write_nonblocking_fd(fd: RawFd, data: &[u8]) -> std::io::Result<usize> {
    loop {
        let written = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
        if written >= 0 {
            return Ok(written as usize);
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Wait for output or leader exit. Both descriptors stay owned by the reader.
fn wait_pty_readable(fd: RawFd, exit_fd: RawFd, timeout: i32) -> AgentdResult<bool> {
    let mut pollfds = [
        libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: exit_fd,
            events: libc::POLLIN,
            revents: 0,
        },
    ];

    loop {
        let ret = unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as _, timeout) };
        if ret < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(AgentdError::Io(err));
        }
        // HUP on the private pipe means the exit watcher has resolved (or its task
        // was cancelled). Do not mistake HUP on the PTY for an empty output tail.
        return Ok(pollfds[1].revents != 0);
    }
}

/// Background task that reads from a PTY master fd and sends output events.
async fn pty_reader_task(
    id: u32,
    master_fd: OwnedFd,
    exit_watcher: ProcessExitWatcher,
    exit_pipe: (OwnedFd, OwnedFd),
    tx: SessionOutputSender,
    output_window: Option<Arc<OutputWindow>>,
    chunk_size: usize,
) {
    let (exit_read, exit_write) = exit_pipe;
    let tx_output = tx.clone();
    let runtime_handle = tokio::runtime::Handle::current();
    let reader = tokio::task::spawn_blocking(move || {
        // Keep nonblocking reads on the dedicated worker: edge-driven readiness
        // alone can strand final output. The duplicate shares flags with stdin.
        let raw = master_fd.as_raw_fd();
        let mut remaining = None;
        let mut buf = vec![0u8; chunk_size];
        loop {
            if remaining.is_none() {
                match wait_pty_readable(raw, exit_read.as_raw_fd(), 0) {
                    Ok(true) => remaining = Some(PTY_EXIT_DRAIN_LIMIT),
                    Ok(false) => {}
                    Err(_) => break,
                }
            }
            let len = remaining.map_or(buf.len(), |n| n.min(buf.len()));
            if len == 0 {
                break;
            }
            let n = unsafe { libc::read(raw, buf.as_mut_ptr().cast(), len) };

            if n > 0 {
                let n = n as usize;
                if let Some(remaining) = &mut remaining {
                    *remaining -= n;
                }
                let sent = runtime_handle.block_on(async {
                    if let Some(window) = &output_window
                        && !window.acquire(n).await
                    {
                        return false;
                    }
                    let Some(permit) = tx_output.reserve(n).await else {
                        return false;
                    };
                    tx_output
                        .send_reserved(id, SessionOutput::Stdout(buf[..n].to_vec()), permit)
                        .await
                });
                if !sent {
                    break;
                }
                continue;
            }
            if n == 0 {
                break;
            }

            match std::io::Error::last_os_error().raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::EAGAIN) if remaining.is_none() => {
                    // Exit may race this empty read. Wake and retry the read before
                    // finishing so bytes queued just before exit are not discarded.
                    if wait_pty_readable(raw, exit_read.as_raw_fd(), -1).is_err() {
                        break;
                    }
                }
                // A nonblocking Linux PTY read flushes pending flip-buffer work
                // before EAGAIN. After leader exit, do not wait for descendant EOF.
                Some(libc::EAGAIN | libc::EIO) => break,
                _ => break,
            }
        }
    });

    // Observe exit concurrently with the reader, then wake its poll. Waiting for
    // the reader first deadlocks when a descendant retains a slave descriptor.
    let code = exit_watcher.await;
    drop(exit_write);
    let _ = reader.await;
    // All accepted output precedes completion, including flow-controlled output.
    let _ = tx.send(id, SessionOutput::Exited(code)).await;
}

/// Background task that reads from piped stdout/stderr and sends output events.
async fn pipe_reader_task(
    id: u32,
    stdout: Option<tokio::process::ChildStdout>,
    stderr: Option<tokio::process::ChildStderr>,
    exit_watcher: ProcessExitWatcher,
    tx: SessionOutputSender,
    output_window: Option<Arc<OutputWindow>>,
    chunk_size: usize,
) {
    let mut stdout = stdout;
    let mut stderr = stderr;
    let mut stdout_eof = stdout.is_none();
    let mut stderr_eof = stderr.is_none();

    let mut stdout_buf = vec![0u8; chunk_size];
    let mut stderr_buf = vec![0u8; chunk_size];

    while !stdout_eof || !stderr_eof {
        tokio::select! {
            result = async {
                match stdout.as_mut() {
                    Some(out) => out.read(&mut stdout_buf).await,
                    None => std::future::pending().await,
                }
            }, if !stdout_eof => {
                match result {
                    Ok(0) | Err(_) => {
                        stdout = None;
                        stdout_eof = true;
                    }
                    Ok(n) => {
                        if let Some(window) = &output_window
                            && !window.acquire(n).await {
                            break;
                        }
                        let Some(permit) = tx.reserve(n).await else {
                            break;
                        };
                        if !tx
                            .send_reserved(
                                id,
                                SessionOutput::Stdout(stdout_buf[..n].to_vec()),
                                permit,
                            )
                            .await
                        {
                            break;
                        }
                    }
                }
            }
            result = async {
                match stderr.as_mut() {
                    Some(err) => err.read(&mut stderr_buf).await,
                    None => std::future::pending().await,
                }
            }, if !stderr_eof => {
                match result {
                    Ok(0) | Err(_) => {
                        stderr = None;
                        stderr_eof = true;
                    }
                    Ok(n) => {
                        if let Some(window) = &output_window
                            && !window.acquire(n).await {
                            break;
                        }
                        let Some(permit) = tx.reserve(n).await else {
                            break;
                        };
                        if !tx
                            .send_reserved(
                                id,
                                SessionOutput::Stderr(stderr_buf[..n].to_vec()),
                                permit,
                            )
                            .await
                        {
                            break;
                        }
                    }
                }
            }
        }
    }

    let code = exit_watcher.await;

    let _ = tx.send(id, SessionOutput::Exited(code)).await;
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use microsandbox_protocol::exec::EXEC_OUTPUT_EVENT_OVERHEAD;
    use std::collections::HashMap;
    use std::io::Read;
    use std::process::{Command as StdCommand, Stdio as StdStdio};
    use std::time::Duration;

    use tokio::sync::mpsc::error::TryRecvError;
    use tokio::time;

    use microsandbox_protocol::exec::ExecRequest;

    use super::*;

    const REAP_HELPER_ENV: &str = "MSB_AGENTD_SESSION_REAP_HELPER";
    const REAP_HELPER_SENTINEL: &str = "session-reap-helper-passed";
    const REAP_TEST_NAME: &str = "session::tests::test_spawn_reaps_adopted_descendant";
    const CONCURRENT_HELPER_ENV: &str = "MSB_AGENTD_CONCURRENT_SPAWN_HELPER";
    const CONCURRENT_HELPER_SENTINEL: &str = "concurrent-spawn-helper-passed";
    const CONCURRENT_TEST_NAME: &str = "session::tests::test_concurrent_spawn_exit_codes";
    const RUNTIME_HELPER_ENV: &str = "MSB_AGENTD_RUNTIME_REPLACEMENT_HELPER";
    const RUNTIME_HELPER_SENTINEL: &str = "runtime-replacement-helper-passed";
    const RUNTIME_TEST_NAME: &str = "session::tests::test_spawn_survives_runtime_replacement";
    const PIPE_OWNER_HELPER_ENV: &str = "MSB_AGENTD_PIPE_OWNER_HELPER";
    const PIPE_OWNER_HELPER_SENTINEL: &str = "pipe-owner-helper-passed";

    #[tokio::test]
    async fn session_output_permit_lives_until_envelope_is_consumed() {
        let (tx, mut rx) = SessionOutputSender::channel();
        assert!(tx.send(7, SessionOutput::Stdout(vec![0; 4096])).await);
        assert_eq!(
            tx.control_budget.available_permits(),
            SESSION_OUTPUT_BYTE_CAPACITY - 4096
        );

        let envelope = rx.recv().await.unwrap();
        assert_eq!(
            tx.control_budget.available_permits(),
            SESSION_OUTPUT_BYTE_CAPACITY - 4096
        );
        drop(envelope);
        assert_eq!(
            tx.control_budget.available_permits(),
            SESSION_OUTPUT_BYTE_CAPACITY
        );
    }

    #[tokio::test]
    async fn scoped_output_sender_captures_client_incarnation() {
        let incarnation = [0x44; 16];
        let (tx, mut rx) = SessionOutputSender::channel();
        let scoped = tx.with_incarnation(Some(incarnation));

        assert!(scoped.send(7, SessionOutput::Exited(0)).await);
        let envelope = rx.recv().await.unwrap();

        assert_eq!(envelope.id, 7);
        assert_eq!(envelope.incarnation, Some(incarnation));
    }

    #[tokio::test]
    async fn split_output_queues_keep_bulk_cleanup_independent() {
        let incarnation = [0x55; 16];
        let (tx, mut control_rx, mut bulk_rx, mut command_rx) =
            SessionOutputSender::split_channel();
        tx.connect_bulk_incarnation(incarnation);
        let scoped = tx.with_incarnation(Some(incarnation));
        let record = BulkRecord {
            id: 9,
            kind: microsandbox_protocol::bulk::BulkKind::Filesystem,
            flow: microsandbox_protocol::bulk::BulkFlow::GuestToHost,
            offset: 0,
            payload: b"bulk".as_slice().into(),
        };
        assert!(
            scoped
                .send(
                    9,
                    SessionOutput::Bulk(BulkSessionOutput::new(record, RawActivity::fs_bytes(4),)),
                )
                .await
        );
        assert!(scoped.send(10, SessionOutput::Exited(0)).await);
        scoped.drop_bulk_flow(9, true);

        assert!(matches!(
            bulk_rx.recv().await.unwrap().output,
            SessionOutput::Bulk(_)
        ));
        assert!(matches!(
            control_rx.recv().await.unwrap().output,
            SessionOutput::Exited(0)
        ));
        assert!(matches!(command_rx.try_recv(), Err(TryRecvError::Empty)));
        assert_eq!(tx.bulk_cleanup().unwrap().pending_counts(), (1, 0));
    }

    #[tokio::test]
    async fn combined_mode_restores_one_ordered_output_queue() {
        let (mut tx, mut control_rx, mut bulk_rx, _command_rx) =
            SessionOutputSender::split_channel();
        tx.disable_bulk_scheduler();
        let record = BulkRecord {
            id: 9,
            kind: microsandbox_protocol::bulk::BulkKind::Filesystem,
            flow: microsandbox_protocol::bulk::BulkFlow::GuestToHost,
            offset: 0,
            payload: b"bulk".as_slice().into(),
        };
        assert!(
            tx.send(
                9,
                SessionOutput::Bulk(BulkSessionOutput::new(record, RawActivity::fs_bytes(4),)),
            )
            .await
        );
        assert!(tx.send(9, SessionOutput::Exited(0)).await);

        assert!(matches!(
            control_rx.recv().await.unwrap().output,
            SessionOutput::Bulk(_)
        ));
        assert!(matches!(
            control_rx.recv().await.unwrap().output,
            SessionOutput::Exited(0)
        ));
        assert!(bulk_rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn control_output_remains_admissible_when_data_budget_is_exhausted() {
        let (tx, mut rx) = SessionOutputSender::channel();
        let full_budget = tx.reserve(SESSION_OUTPUT_BYTE_CAPACITY).await.unwrap();

        assert!(tx.send(9, SessionOutput::Exited(0)).await);
        let envelope = rx.recv().await.unwrap();
        assert!(matches!(envelope.output, SessionOutput::Exited(0)));
        drop(full_budget);
    }
    const PIPE_OWNER_TEST_NAME: &str =
        "session::tests::test_piped_process_exit_outlives_spawning_runtime";

    #[test]
    fn test_missing_account_database_is_not_a_lookup_failure() {
        for rc in [libc::ENOENT, libc::ESRCH, libc::EBADF, libc::EPERM] {
            assert!(is_missing_entry_error(rc));
        }

        for rc in [libc::EIO, libc::ENOMEM, libc::ERANGE, libc::EMFILE] {
            assert!(!is_missing_entry_error(rc));
        }
    }

    #[test]
    fn test_spawn_reaps_adopted_descendant() {
        if std::env::var_os(REAP_HELPER_ENV).is_some() {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("session reap test runtime");
            runtime.block_on(run_adopted_descendant_scenario());
            println!("{REAP_HELPER_SENTINEL}");
            return;
        }

        let mut helper = StdCommand::new(std::env::current_exe().expect("current test binary"))
            .args(["--exact", REAP_TEST_NAME, "--nocapture"])
            .env(REAP_HELPER_ENV, "1")
            .stdout(StdStdio::piped())
            .spawn()
            .expect("spawn isolated session reap test");
        let mut output = String::new();
        helper
            .stdout
            .take()
            .expect("helper stdout")
            .read_to_string(&mut output)
            .expect("read helper stdout");

        match helper.wait() {
            Ok(status) => assert!(status.success(), "helper failed: {status}\n{output}"),
            Err(error) if error.raw_os_error() == Some(libc::ECHILD) => {}
            Err(error) => panic!("wait for helper: {error}"),
        }
        assert!(
            output.contains(REAP_HELPER_SENTINEL),
            "helper did not complete the session reap scenario:\n{output}"
        );
    }

    async fn run_adopted_descendant_scenario() {
        let ret = unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1) };
        assert_eq!(
            ret,
            0,
            "set child subreaper: {}",
            std::io::Error::last_os_error()
        );

        let (tx, mut rx) = SessionOutputSender::channel();
        let req = ExecRequest {
            cmd: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "sleep 30 & echo $!".to_string()],
            env: Vec::new(),
            cwd: None,
            user: None,
            tty: false,
            rows: 24,
            cols: 80,
            rlimits: Vec::new(),
        };

        let session = ExecSession::spawn(
            17,
            &req,
            &[],
            tx,
            None,
            SecurityProfile::Default,
            None,
            None,
        )
        .expect("spawn background descendant session");
        let leader_pid = session.pid() as i32;
        let mut stdout = Vec::new();
        time::timeout(Duration::from_secs(10), async {
            while !stdout.contains(&b'\n') {
                let envelope = rx.recv().await.expect("session output");
                assert_eq!(envelope.id, 17);
                match envelope.output {
                    SessionOutput::Stdout(data) => stdout.extend_from_slice(&data),
                    SessionOutput::Exited(code) => panic!("session exited early with {code}"),
                    SessionOutput::LaunchFailed(failure) => panic!("launch failed: {failure:?}"),
                    SessionOutput::Launched
                    | SessionOutput::Stderr(_)
                    | SessionOutput::Raw(_)
                    | SessionOutput::Bulk(_) => {}
                }
            }
        })
        .await
        .expect("wait for background descendant session");

        let descendant_pid: i32 = String::from_utf8(stdout)
            .expect("descendant PID is UTF-8")
            .trim()
            .parse()
            .expect("parse descendant PID");
        let expected_parent = std::process::id().to_string();
        let status_path = format!("/proc/{descendant_pid}/status");
        time::timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(status) = std::fs::read_to_string(&status_path)
                    && status
                        .lines()
                        .find_map(|line| line.strip_prefix("PPid:"))
                        .is_some_and(|ppid| ppid.trim() == expected_parent)
                {
                    break;
                }
                time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("descendant should be adopted by the helper subreaper");

        let leader_path = format!("/proc/{leader_pid}");
        time::timeout(Duration::from_secs(5), async {
            while std::path::Path::new(&leader_path).exists() {
                time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("direct child should be reaped before signalling its descendants");

        session
            .send_signal(libc::SIGTERM)
            .expect("signal descendants through completed process registration");
        let exit = time::timeout(Duration::from_secs(5), async {
            loop {
                let envelope = rx.recv().await.expect("session output after signal");
                assert_eq!(envelope.id, 17);
                if let SessionOutput::Exited(code) = envelope.output {
                    break code;
                }
            }
        })
        .await
        .expect("session should finish after its descendant is signalled");
        assert_eq!(exit, 0);

        let proc_path = format!("/proc/{descendant_pid}");
        time::timeout(Duration::from_secs(5), async {
            while std::path::Path::new(&proc_path).exists() {
                time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("descendant should be reaped");

        let ret = unsafe { libc::waitpid(descendant_pid, ptr::null_mut(), libc::WNOHANG) };
        assert_eq!(ret, -1, "descendant {descendant_pid} was not reaped");
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
    }

    #[test]
    fn test_concurrent_spawn_exit_codes() {
        if std::env::var_os(CONCURRENT_HELPER_ENV).is_some() {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("concurrent spawn test runtime");
            runtime.block_on(run_concurrent_spawn_scenario());
            println!("{CONCURRENT_HELPER_SENTINEL}");
            return;
        }

        let mut helper = StdCommand::new(std::env::current_exe().expect("current test binary"))
            .args(["--exact", CONCURRENT_TEST_NAME, "--nocapture"])
            .env(CONCURRENT_HELPER_ENV, "1")
            .stdout(StdStdio::piped())
            .spawn()
            .expect("spawn isolated concurrent session test");
        let mut output = String::new();
        helper
            .stdout
            .take()
            .expect("helper stdout")
            .read_to_string(&mut output)
            .expect("read helper stdout");

        match helper.wait() {
            Ok(status) => assert!(status.success(), "helper failed: {status}\n{output}"),
            Err(error) if error.raw_os_error() == Some(libc::ECHILD) => {}
            Err(error) => panic!("wait for helper: {error}"),
        }
        assert!(
            output.contains(CONCURRENT_HELPER_SENTINEL),
            "helper did not complete the concurrent spawn scenario:\n{output}"
        );
    }

    async fn run_concurrent_spawn_scenario() {
        const PROCESS_COUNT: u32 = 12;

        let runtime_handle = tokio::runtime::Handle::current();
        let (tx, mut rx) = SessionOutputSender::channel();
        let mut spawn_threads = Vec::new();
        for offset in 0..PROCESS_COUNT {
            let handle = runtime_handle.clone();
            let tx = tx.clone();
            spawn_threads.push(std::thread::spawn(move || {
                let _runtime = handle.enter();
                let code = 20 + offset as i32;
                let req = ExecRequest {
                    cmd: "/bin/sh".to_string(),
                    args: vec!["-c".to_string(), format!("exit {code}")],
                    env: Vec::new(),
                    cwd: None,
                    user: None,
                    tty: offset % 2 == 1,
                    rows: 24,
                    cols: 80,
                    rlimits: Vec::new(),
                };
                ExecSession::spawn(
                    100 + offset,
                    &req,
                    &[],
                    tx,
                    None,
                    SecurityProfile::Default,
                    None,
                    None,
                )
            }));
        }
        drop(tx);

        let mut sessions = Vec::new();
        for thread in spawn_threads {
            sessions.push(
                thread
                    .join()
                    .expect("concurrent spawn thread")
                    .expect("concurrent process spawn"),
            );
        }

        let mut exits = HashMap::new();
        time::timeout(Duration::from_secs(15), async {
            while exits.len() < PROCESS_COUNT as usize {
                let envelope = rx.recv().await.expect("session output");
                if let SessionOutput::Exited(code) = envelope.output {
                    exits.insert(envelope.id, code);
                }
            }
        })
        .await
        .expect("wait for concurrent exits");

        for offset in 0..PROCESS_COUNT {
            assert_eq!(exits.get(&(100 + offset)), Some(&(20 + offset as i32)));
        }
        drop(sessions);
    }

    #[test]
    fn test_spawn_survives_runtime_replacement() {
        if std::env::var_os(RUNTIME_HELPER_ENV).is_some() {
            run_runtime_replacement_scenario();
            println!("{RUNTIME_HELPER_SENTINEL}");
            return;
        }

        let mut helper = StdCommand::new(std::env::current_exe().expect("current test binary"))
            .args(["--exact", RUNTIME_TEST_NAME, "--nocapture"])
            .env(RUNTIME_HELPER_ENV, "1")
            .stdout(StdStdio::piped())
            .spawn()
            .expect("spawn isolated runtime replacement test");
        let mut output = String::new();
        helper
            .stdout
            .take()
            .expect("helper stdout")
            .read_to_string(&mut output)
            .expect("read helper stdout");

        match helper.wait() {
            Ok(status) => assert!(status.success(), "helper failed: {status}\n{output}"),
            Err(error) if error.raw_os_error() == Some(libc::ECHILD) => {}
            Err(error) => panic!("wait for helper: {error}"),
        }
        assert!(
            output.contains(RUNTIME_HELPER_SENTINEL),
            "helper did not complete the runtime replacement scenario:\n{output}"
        );
    }

    fn run_runtime_replacement_scenario() {
        for (id, code) in [(201, 51), (202, 52)] {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("replacement test runtime");
            runtime.block_on(run_single_pipe_spawn(id, code));
        }
    }

    async fn run_single_pipe_spawn(id: u32, code: i32) {
        let (tx, mut rx) = SessionOutputSender::channel();
        let req = ExecRequest {
            cmd: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), format!("exit {code}")],
            env: Vec::new(),
            cwd: None,
            user: None,
            tty: false,
            rows: 24,
            cols: 80,
            rlimits: Vec::new(),
        };
        let _session = ExecSession::spawn(
            id,
            &req,
            &[],
            tx,
            None,
            SecurityProfile::Default,
            None,
            None,
        )
        .expect("spawn session on replacement runtime");

        let actual = time::timeout(Duration::from_secs(5), async {
            loop {
                let envelope = rx.recv().await.expect("session output");
                assert_eq!(envelope.id, id);
                if let SessionOutput::Exited(actual) = envelope.output {
                    break actual;
                }
            }
        })
        .await
        .expect("wait for exit on replacement runtime");
        assert_eq!(actual, code);
    }

    #[test]
    fn test_piped_process_exit_outlives_spawning_runtime() {
        if std::env::var_os(PIPE_OWNER_HELPER_ENV).is_some() {
            run_piped_process_exit_scenario();
            println!("{PIPE_OWNER_HELPER_SENTINEL}");
            return;
        }

        let mut helper = StdCommand::new(std::env::current_exe().expect("current test binary"))
            .args(["--exact", PIPE_OWNER_TEST_NAME, "--nocapture"])
            .env(PIPE_OWNER_HELPER_ENV, "1")
            .stdout(StdStdio::piped())
            .spawn()
            .expect("spawn isolated pipe owner test");
        let mut output = String::new();
        helper
            .stdout
            .take()
            .expect("helper stdout")
            .read_to_string(&mut output)
            .expect("read helper stdout");

        match helper.wait() {
            Ok(status) => assert!(status.success(), "helper failed: {status}\n{output}"),
            Err(error) if error.raw_os_error() == Some(libc::ECHILD) => {}
            Err(error) => panic!("wait for helper: {error}"),
        }
        assert!(
            output.contains(PIPE_OWNER_HELPER_SENTINEL),
            "helper did not complete the pipe owner scenario:\n{output}"
        );
    }

    fn run_piped_process_exit_scenario() {
        let process_manager = ProcessManager::get().expect("get process manager");
        let spawning_runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("spawning runtime");
        let exit_watcher = {
            let _runtime_guard = spawning_runtime.enter();
            let spawn_guard = process_manager.spawn_guard().expect("spawn guard");
            #[allow(clippy::zombie_processes)] // The process manager owns the exit status.
            let child = StdCommand::new("/bin/sh")
                .args(["-c", "exit 63"])
                .spawn()
                .expect("spawn process");
            spawn_guard.track(child.id() as i32).expect("track process")
        };
        drop(spawning_runtime);

        let waiting_runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("waiting runtime");
        let code = waiting_runtime.block_on(async {
            time::timeout(Duration::from_secs(5), exit_watcher)
                .await
                .expect("wait for piped process exit")
        });
        assert_eq!(code, 63);
    }

    // Run on Linux as root with CAP_SYS_RESOURCE and a finite memlock hard limit.
    // The test executable must be static so nofile=0 cannot block its loader.
    // For Docker: --cap-add SYS_RESOURCE --ulimit memlock=8388608:8388608.
    #[test]
    #[ignore = "requires root, CAP_SYS_RESOURCE, finite memlock, and a static test binary"]
    fn test_piped_nonroot_rlimits() {
        check_nonroot_rlimits(false);
    }

    #[test]
    #[ignore = "requires root, CAP_SYS_RESOURCE, finite memlock, and a static test binary"]
    fn test_pty_nonroot_rlimits() {
        check_nonroot_rlimits(true);
    }

    fn check_nonroot_rlimits(tty: bool) {
        const PROBE_ENV: &str = "MSB_AGENTD_RLIMIT_PROBE";
        if let Ok(expected) = std::env::var(PROBE_ENV) {
            // This branch runs after the real session fork/exec and user switch.
            assert_eq!(unsafe { libc::geteuid() }, 65534);
            assert_eq!(unsafe { libc::getegid() }, 65534);
            let expected: u64 = expected.parse().unwrap();
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            assert_eq!(
                unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) },
                0
            );
            assert_eq!((limit.rlim_cur, limit.rlim_max), (expected, expected));
            assert_eq!(
                unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
                0
            );
            assert_eq!((limit.rlim_cur, limit.rlim_max), (0, 0));
            return;
        }

        assert_eq!(unsafe { libc::geteuid() }, 0, "requires guest root");
        let mut baseline = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut baseline) },
            0
        );
        assert_ne!(
            baseline.rlim_max,
            libc::RLIM_INFINITY,
            "requires a finite baseline"
        );
        let raised = baseline.rlim_max.checked_add(1024 * 1024).unwrap();
        let user = lookup_passwd_by_uid(65534).expect("look up nobody");
        assert!(
            matches!(user, ResolvedUserLookup::Known(_)),
            "requires UID 65534 in /etc/passwd to exercise initgroups"
        );
        let test_name = if tty {
            "session::tests::test_pty_nonroot_rlimits"
        } else {
            "session::tests::test_piped_nonroot_rlimits"
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            for profile in [SecurityProfile::Default, SecurityProfile::Restricted] {
                let (tx, mut rx) = SessionOutputSender::channel();
                let req = ExecRequest {
                    cmd: std::env::current_exe().unwrap().to_str().unwrap().into(),
                    args: vec![
                        "--exact".into(),
                        test_name.into(),
                        "--ignored".into(),
                        "--nocapture".into(),
                    ],
                    env: vec![format!("{PROBE_ENV}={raised}")],
                    cwd: None,
                    user: Some("65534:65534".into()),
                    tty,
                    rows: 24,
                    cols: 80,
                    rlimits: vec![
                        microsandbox_protocol::exec::ExecRlimit {
                            resource: "memlock".into(),
                            soft: raised,
                            hard: raised,
                        },
                        microsandbox_protocol::exec::ExecRlimit {
                            resource: "nofile".into(),
                            soft: 0,
                            hard: 0,
                        },
                    ],
                };
                let session = ExecSession::spawn(7, &req, &[], tx, None, profile, None, None)
                    .expect("spawn non-root command with raised memlock and nofile=0");
                let result = time::timeout(Duration::from_secs(10), async {
                    let mut output = Vec::new();
                    while let Some(envelope) = rx.recv().await {
                        match envelope.output {
                            SessionOutput::Exited(code) => return (code, output),
                            SessionOutput::Stdout(data) | SessionOutput::Stderr(data) => {
                                output.extend(data)
                            }
                            _ => {}
                        }
                    }
                    panic!("session closed without an exit status");
                })
                .await;
                if result.is_err() {
                    let _ = session.send_signal(libc::SIGKILL);
                }
                let (code, output) = result.expect("non-root command timed out");
                assert_eq!(code, 0, "{}", String::from_utf8_lossy(&output));
            }
        });

        let mut after = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut after) },
            0
        );
        assert_eq!(
            (after.rlim_cur, after.rlim_max),
            (baseline.rlim_cur, baseline.rlim_max)
        );
    }

    /// Run `/usr/bin/env` and return its output.
    async fn spawned_env(tty: bool, env: Vec<String>, removed_env: &[String]) -> String {
        let (tx, mut rx) = SessionOutputSender::channel();
        let req = ExecRequest {
            cmd: "/usr/bin/env".to_string(),
            args: Vec::new(),
            env,
            cwd: None,
            user: None,
            tty,
            rows: 24,
            cols: 80,
            rlimits: Vec::new(),
        };
        let session = ExecSession::spawn(
            7,
            &req,
            removed_env,
            tx,
            None,
            SecurityProfile::Default,
            None,
            None,
        )
        .expect("spawn env session");
        let result = time::timeout(Duration::from_secs(10), async {
            let mut output = Vec::new();
            while let Some(envelope) = rx.recv().await {
                match envelope.output {
                    SessionOutput::Exited(code) => return (code, output),
                    SessionOutput::Stdout(data) | SessionOutput::Stderr(data) => {
                        output.extend(data)
                    }
                    SessionOutput::LaunchFailed(failure) => panic!("launch failed: {failure:?}"),
                    SessionOutput::Launched | SessionOutput::Raw(_) | SessionOutput::Bulk(_) => {}
                }
            }
            panic!("session closed without an exit status");
        })
        .await;
        if result.is_err() {
            let _ = session.send_signal(libc::SIGKILL);
        }
        let (code, output) = result.expect("env session timed out");
        let output = String::from_utf8_lossy(&output).replace('\r', "");
        assert_eq!(code, 0, "{output}");
        output
    }

    #[tokio::test]
    async fn test_spawn_drops_removed_env_and_keeps_request_env() {
        // The test process always has PATH, so the child inherits it unless dropped.
        assert!(std::env::var_os("PATH").is_some());
        for tty in [false, true] {
            let kept = spawned_env(tty, vec!["KEPT=1".to_string()], &[]).await;
            assert!(kept.lines().any(|line| line.starts_with("PATH=")), "{kept}");

            let dropped = spawned_env(
                tty,
                vec!["KEPT=1".to_string()],
                &["PATH".to_string(), "KEPT".to_string()],
            )
            .await;
            assert!(
                !dropped.lines().any(|line| line.starts_with("PATH=")),
                "tty={tty}: {dropped}"
            );
            // Request entries are set after the drop, so they win.
            assert!(
                dropped.lines().any(|line| line == "KEPT=1"),
                "tty={tty}: {dropped}"
            );
            // HOME is set per exec after the drop when the request has none.
            assert!(
                dropped.lines().any(|line| line.starts_with("HOME=")),
                "tty={tty}: {dropped}"
            );
        }
    }

    #[tokio::test]
    async fn pty_skips_environment_entries_that_cannot_be_set() {
        let request: ExecRequest = serde_json::from_value(serde_json::json!({
            "cmd": "/usr/bin/env",
            "env": ["BAD=a\0b", "BAD\0KEY=x", "=empty", "KEPT=1"],
            "tty": true,
        }))
        .unwrap();
        let (tx, mut rx) = SessionOutputSender::channel();
        let _session = ExecSession::spawn(
            7,
            &request,
            &[],
            tx,
            None,
            SecurityProfile::Default,
            None,
            None,
        )
        .expect("spawn env");

        let mut output = Vec::new();
        time::timeout(Duration::from_secs(5), async {
            while let Some(envelope) = rx.recv().await {
                match envelope.output {
                    SessionOutput::Stdout(data) => output.extend(data),
                    SessionOutput::Exited(code) => return assert_eq!(code, 0),
                    _ => {}
                }
            }
            panic!("env session closed without an exit status");
        })
        .await
        .expect("env session timed out");
        let output = String::from_utf8_lossy(&output).replace('\r', "");
        assert!(output.lines().any(|line| line == "KEPT=1"), "{output}");
        assert!(
            !output
                .lines()
                .any(|line| line.starts_with("BAD") || line.starts_with('=')),
            "{output}"
        );
    }

    #[tokio::test]
    async fn exec_refuses_a_regular_file_as_cwd() {
        assert_exec_refuses_invalid_cwd("/etc/passwd", libc::ENOTDIR).await;
    }

    #[tokio::test]
    async fn exec_refuses_a_missing_directory_as_cwd() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");

        assert_exec_refuses_invalid_cwd(missing.to_str().unwrap(), libc::ENOENT).await;
    }

    /// Await the launch result and release held stdin, as the agent loop does.
    async fn await_launch(
        session: &mut ExecSession,
        rx: &mut mpsc::Receiver<SessionOutputEnvelope>,
    ) {
        let event = time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("launch result timed out")
            .expect("launch result");
        assert!(matches!(event.output, SessionOutput::Launched));
        session.mark_launched();
    }

    async fn next_launch_failure(rx: &mut mpsc::Receiver<SessionOutputEnvelope>) -> ExecFailed {
        let event = time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("launch result timed out")
            .expect("launch result");
        let SessionOutput::LaunchFailed(failure) = event.output else {
            panic!("expected a launch failure");
        };
        failure
    }

    async fn assert_exec_refuses_invalid_cwd(cwd: &str, errno: i32) {
        for tty in [false, true] {
            let mut request: ExecRequest = serde_json::from_value(serde_json::json!({
                "cmd": "/bin/pwd",
                "cwd": "/usr",
                "tty": tty,
            }))
            .unwrap();

            let (tx, mut rx) = SessionOutputSender::channel();
            let _session = ExecSession::spawn(
                7,
                &request,
                &[],
                tx,
                None,
                SecurityProfile::Default,
                None,
                None,
            )
            .expect("spawn pwd in /usr");

            let (code, output) = time::timeout(Duration::from_secs(5), async {
                let mut output = Vec::new();
                while let Some(envelope) = rx.recv().await {
                    match envelope.output {
                        SessionOutput::Stdout(data) => output.extend(data),
                        SessionOutput::Exited(code) => return (code, output),
                        _ => {}
                    }
                }
                panic!("pwd session closed without an exit status");
            })
            .await
            .expect("pwd session timed out");

            assert_eq!(code, 0, "tty={tty}");
            let output = String::from_utf8_lossy(&output).replace('\r', "");
            assert_eq!(output, "/usr\n", "tty={tty}");

            request.cwd = Some(cwd.to_owned());
            let (tx, mut rx) = SessionOutputSender::channel();
            let _session = ExecSession::spawn(
                8,
                &request,
                &[],
                tx,
                None,
                SecurityProfile::Default,
                None,
                None,
            )
            .expect("fork pwd");

            let failure = next_launch_failure(&mut rx).await;
            assert_eq!(failure.errno, Some(errno), "tty={tty} cwd={cwd}");
            if tty {
                assert_eq!(failure.stage.as_deref(), Some("chdir"));
                assert_eq!(failure.kind, ExecFailureKind::BadCwd);
            } else {
                assert_eq!(failure.stage.as_deref(), Some("Command::spawn"));
            }
        }
    }

    #[tokio::test]
    async fn stdin_acknowledgements_require_runtime_policy() {
        for tty in [false, true] {
            for policy in [None, Some(ExecLimits::default())] {
                let (tx, mut rx) = SessionOutputSender::channel();
                let req: ExecRequest = serde_json::from_value(serde_json::json!({
                    "cmd": "/bin/sh",
                    "args": ["-c", "IFS= read -r value; printf '%s' \"$value\""],
                    "tty": tty,
                }))
                .unwrap();
                let mut session = ExecSession::spawn(
                    19,
                    &req,
                    &[],
                    tx,
                    None,
                    SecurityProfile::Default,
                    None,
                    policy,
                )
                .expect("spawn stdin credit session");
                await_launch(&mut session, &mut rx).await;
                assert_eq!(session.take_stdin_ack(), None);
                session.enqueue_stdin(b"hello\n".to_vec(), None).unwrap();
                assert_eq!(session.take_stdin_ack(), policy.map(|_| 6));
                assert_eq!(session.take_stdin_ack(), None);

                let mut output = Vec::new();
                let mut consumed = 0_u64;
                let result = time::timeout(Duration::from_secs(5), async {
                    while let Some(envelope) = rx.recv().await {
                        match envelope.output {
                            SessionOutput::Stdout(data) => {
                                consumed +=
                                    data.len() as u64 + u64::from(EXEC_OUTPUT_EVENT_OVERHEAD);
                                output.extend_from_slice(&data);
                            }
                            SessionOutput::Exited(code) => return code,
                            _ => {}
                        }
                    }
                    panic!("missing process exit");
                })
                .await;
                if result.is_err() {
                    let _ = session.send_signal(libc::SIGKILL);
                }
                assert_eq!(result.unwrap(), 0);
                assert!(output.ends_with(b"hello"));
                if policy.is_some() {
                    assert_eq!(
                        session.finish(0),
                        None,
                        "unread output must retain the execution"
                    );
                    session.acknowledge_output(consumed).unwrap();
                    assert_eq!(session.take_completed_exit(), Some(0));
                    assert_eq!(
                        session.take_completed_exit(),
                        None,
                        "completion releases the execution only once"
                    );
                } else {
                    assert_eq!(
                        session.finish(0),
                        Some(0),
                        "legacy execution must not wait for acknowledgements"
                    );
                }
            }
        }
    }

    /// Own only the descendant created by this test, including assertion failures.
    struct PtyTestChild(i32);

    impl Drop for PtyTestChild {
        fn drop(&mut self) {
            unsafe { libc::kill(self.0, libc::SIGKILL) };
        }
    }

    #[tokio::test]
    async fn pty_leader_exit_preserves_tail_and_background_child() {
        check_pty_leader_exit(false).await;
    }

    #[tokio::test]
    async fn pty_kill_preserves_tail_and_background_child() {
        check_pty_leader_exit(true).await;
    }

    async fn check_pty_leader_exit(kill: bool) {
        for controlled in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let pidfile = dir.path().join("child");
            let after_output = if kill {
                "while :; do sleep 1; done"
            } else {
                "exit 7"
            };
            // A separate process group models an interactive shell's background job.
            // Ignore HUP, which the kernel/shell can send independently of agentd.
            let command = format!(
                "trap '' HUP; setsid sh -c 'trap \"\" HUP; echo $$ > {}; exec sleep 30' & \
                 while [ ! -s {} ]; do sleep .01; done; \
                 head -c 2097152 /dev/zero | tr '\\000' x; printf '<END>'; {after_output}",
                pidfile.display(),
                pidfile.display(),
            );
            let req: ExecRequest = serde_json::from_value(serde_json::json!({
                "cmd": "/bin/sh", "args": ["-c", command], "tty": true,
            }))
            .unwrap();
            let policy = controlled.then(|| ExecLimits {
                output_limit: 1024,
                output_chunk_size: 512,
                ..ExecLimits::default()
            });
            let (tx, mut rx) = SessionOutputSender::channel();
            let mut session = ExecSession::spawn(
                71,
                &req,
                &[],
                tx,
                None,
                SecurityProfile::Default,
                None,
                policy,
            )
            .unwrap();
            let child = time::timeout(Duration::from_secs(3), async {
                loop {
                    if let Ok(pid) = std::fs::read_to_string(&pidfile)
                        && let Ok(pid) = pid.trim().parse::<i32>()
                    {
                        break PtyTestChild(pid);
                    }
                    time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("background child starts");
            // Exercise a full output window before allowing the consumer to drain.
            time::sleep(Duration::from_millis(100)).await;
            let mut output = Vec::new();
            let mut consumed = 0;
            let mut signalled = false;
            let result = time::timeout(Duration::from_secs(5), async {
                loop {
                    let event = rx.recv().await.expect("completion event");
                    match event.output {
                        SessionOutput::Stdout(data) => {
                            consumed += data.len() as u64 + u64::from(EXEC_OUTPUT_EVENT_OVERHEAD);
                            output.extend_from_slice(&data);
                            if controlled {
                                session.acknowledge_output(consumed).unwrap();
                            }
                            if kill && !signalled && output.ends_with(b"<END>") {
                                session.send_signal(libc::SIGKILL).unwrap();
                                signalled = true;
                            }
                        }
                        SessionOutput::Exited(code) => break code,
                        SessionOutput::Launched => {}
                        _ => panic!("unexpected PTY event"),
                    }
                }
            })
            .await;
            if result.is_err() {
                let _ = session.send_signal(libc::SIGKILL);
            }
            let code = result.expect("leader completion must not wait for its child");
            assert_eq!(code, if kill { -1 } else { 7 });
            let mut expected = vec![b'x'; 2097152];
            expected.extend_from_slice(b"<END>");
            assert_eq!(output, expected, "preserve every byte before completion");
            assert_eq!(session.finish(code), Some(code));
            drop(session);
            time::sleep(Duration::from_millis(20)).await;
            let stat = std::fs::read_to_string(format!("/proc/{}/stat", child.0)).unwrap();
            assert!(
                !stat.split_once(") ").unwrap().1.starts_with('Z'),
                "child became a zombie"
            );
            assert_eq!(
                unsafe { libc::kill(child.0, 0) },
                0,
                "completion must not kill the child"
            );
        }
    }

    #[tokio::test]
    async fn pty_noisy_descendant_cannot_postpone_completion() {
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("child");
        let command = format!(
            "trap '' HUP; setsid sh -c 'trap \"\" HUP PIPE; echo $$ > {}; \
             while :; do printf cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc; done' & \
             while [ ! -s {} ]; do sleep .01; done; exit 7",
            pidfile.display(),
            pidfile.display(),
        );
        let req: ExecRequest = serde_json::from_value(serde_json::json!({
            "cmd": "/bin/sh", "args": ["-c", command], "tty": true,
        }))
        .unwrap();
        let (tx, mut rx) = SessionOutputSender::channel();
        let session = ExecSession::spawn(
            73,
            &req,
            &[],
            tx,
            None,
            SecurityProfile::Default,
            None,
            None,
        )
        .unwrap();
        let child = time::timeout(Duration::from_secs(3), async {
            loop {
                if let Ok(pid) = std::fs::read_to_string(&pidfile)
                    && let Ok(pid) = pid.trim().parse::<i32>()
                {
                    break PtyTestChild(pid);
                }
                time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let result = time::timeout(Duration::from_secs(5), async {
            loop {
                let event = rx.recv().await.expect("completion event");
                if let SessionOutput::Exited(code) = event.output {
                    break code;
                }
            }
        })
        .await;
        assert_eq!(result.expect("noisy child must not prolong completion"), 7);
        drop(session);
        assert_eq!(unsafe { libc::kill(child.0, 0) }, 0);
    }

    #[tokio::test]
    async fn pty_closed_output_does_not_complete_a_live_leader() {
        let (tx, mut rx) = SessionOutputSender::channel();
        let req: ExecRequest = serde_json::from_value(serde_json::json!({
            "cmd": "/bin/sh", "args": ["-c", "exec </dev/null >/dev/null 2>&1; sleep .3; exit 9"], "tty": true,
        })).unwrap();
        let mut session = ExecSession::spawn(
            72,
            &req,
            &[],
            tx,
            None,
            SecurityProfile::Default,
            None,
            None,
        )
        .unwrap();
        await_launch(&mut session, &mut rx).await;
        assert!(
            time::timeout(Duration::from_millis(50), rx.recv())
                .await
                .is_err()
        );
        let event = time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(event.output, SessionOutput::Exited(9)));
    }

    #[tokio::test]
    async fn test_pty_reader_drains_ready_fd() {
        let (tx, mut rx) = SessionOutputSender::channel();
        let req = ExecRequest {
            cmd: "/bin/sh".to_string(),
            args: vec![
                "-c".to_string(),
                "i=0; while [ $i -lt 256 ]; do printf AAAA; i=$((i+1)); done; printf SECOND; sleep 0.1; printf '<END>\\n'; sleep 0.1; exit 0"
                    .to_string(),
            ],
            env: vec!["PATH=/usr/local/bin:/usr/bin:/bin".to_string()],
            cwd: None,
            user: None,
            tty: true,
            rows: 24,
            cols: 80,
            rlimits: Vec::new(),
        };

        let session =
            ExecSession::spawn(7, &req, &[], tx, None, SecurityProfile::Default, None, None)
                .expect("spawn pty session");
        let mut stdout = Vec::new();
        let mut exit = None;

        let recv_result = time::timeout(Duration::from_secs(15), async {
            while let Some(envelope) = rx.recv().await {
                assert_eq!(envelope.id, 7);
                match envelope.output {
                    SessionOutput::Stdout(data) => stdout.extend_from_slice(&data),
                    SessionOutput::Exited(code) => {
                        exit = Some(code);
                        break;
                    }
                    SessionOutput::LaunchFailed(failure) => panic!("launch failed: {failure:?}"),
                    SessionOutput::Launched
                    | SessionOutput::Stderr(_)
                    | SessionOutput::Raw(_)
                    | SessionOutput::Bulk(_) => {}
                }
            }
        })
        .await;

        if recv_result.is_err() {
            let _ = session.send_signal(libc::SIGKILL);
            panic!("timed out waiting for PTY output");
        }

        assert_eq!(exit, Some(0));

        let second = stdout
            .windows(b"SECOND".len())
            .position(|window| window == b"SECOND");
        let end = stdout
            .windows(b"<END>".len())
            .position(|window| window == b"<END>");

        assert!(
            matches!((second, end), (Some(second), Some(end)) if second < end),
            "expected immediate PTY write to arrive before later output; got {:?}",
            String::from_utf8_lossy(&stdout),
        );
    }

    #[test]
    fn test_resolve_user_spec_for_current_uid_gid() {
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        let resolved = resolve_user_spec(&format!("{uid}:{gid}")).expect("resolve numeric user");
        assert_eq!(resolved.uid, uid);
        assert_eq!(resolved.gid, gid);
    }

    #[test]
    fn test_request_user_overrides_config_default() {
        let req = ExecRequest {
            cmd: "/bin/true".to_string(),
            args: Vec::new(),
            env: Vec::new(),
            cwd: None,
            user: Some("1:1".to_string()),
            tty: false,
            rows: 24,
            cols: 80,
            rlimits: Vec::new(),
        };

        let resolved = resolve_requested_user(&req, Some("0:0")).expect("resolve requested user");
        assert_eq!(resolved.unwrap().uid, 1);
    }

    #[test]
    fn test_config_default_user_used_when_request_has_none() {
        let req = ExecRequest {
            cmd: "/bin/true".to_string(),
            args: Vec::new(),
            env: Vec::new(),
            cwd: None,
            user: None,
            tty: false,
            rows: 24,
            cols: 80,
            rlimits: Vec::new(),
        };

        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        let resolved = resolve_requested_user(&req, Some(&format!("{uid}:{gid}")))
            .expect("resolve with config default");
        let resolved = resolved.expect("should resolve to a user");
        assert_eq!(resolved.uid, uid);
        assert_eq!(resolved.gid, gid);
    }

    #[test]
    fn test_request_without_user_does_not_apply_user_switch() {
        let req = ExecRequest {
            cmd: "/bin/true".to_string(),
            args: Vec::new(),
            env: Vec::new(),
            cwd: None,
            user: None,
            tty: false,
            rows: 24,
            cols: 80,
            rlimits: Vec::new(),
        };

        let resolved = resolve_requested_user(&req, None).expect("resolve absent user");
        assert!(resolved.is_none());
    }

    #[test]
    fn test_default_user_absent_resolves_to_root() {
        let resolved = resolve_default_user(None).expect("resolve absent default user");
        assert_eq!(resolved, (0, 0));
    }

    #[test]
    fn test_default_home_dir_uses_resolved_user_home() {
        let req = ExecRequest {
            cmd: "/bin/true".to_string(),
            args: Vec::new(),
            env: Vec::new(),
            cwd: None,
            user: None,
            tty: false,
            rows: 24,
            cols: 80,
            rlimits: Vec::new(),
        };
        let user = ResolvedUser {
            uid: 1000,
            gid: 1000,
            initgroups_user: None,
            home_dir: Some(CString::new("/home/tester").unwrap()),
        };

        assert_eq!(
            default_home_dir(&req, Some(&user))
                .expect("resolve default home")
                .as_deref()
                .map(CStr::to_string_lossy),
            Some("/home/tester".into()),
        );
    }

    #[test]
    fn test_default_home_dir_uses_root_when_user_absent() {
        let req = ExecRequest {
            cmd: "/bin/true".to_string(),
            args: Vec::new(),
            env: Vec::new(),
            cwd: None,
            user: None,
            tty: false,
            rows: 24,
            cols: 80,
            rlimits: Vec::new(),
        };
        let root = resolve_user_spec(DEFAULT_USER_SPEC).expect("resolve implicit root");

        assert_eq!(
            default_home_dir(&req, None)
                .expect("resolve default home")
                .as_deref()
                .map(CStr::to_string_lossy),
            root.home_dir.as_deref().map(CStr::to_string_lossy),
        );
    }

    #[test]
    fn test_default_home_dir_respects_explicit_home_env() {
        let req = ExecRequest {
            cmd: "/bin/true".to_string(),
            args: Vec::new(),
            env: vec!["HOME=/tmp/custom".to_string()],
            cwd: None,
            user: None,
            tty: false,
            rows: 24,
            cols: 80,
            rlimits: Vec::new(),
        };
        let user = ResolvedUser {
            uid: 1000,
            gid: 1000,
            initgroups_user: None,
            home_dir: Some(CString::new("/home/tester").unwrap()),
        };

        assert!(
            default_home_dir(&req, Some(&user))
                .expect("resolve default home")
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_spawn_pipe_error_does_not_include_probe_details() {
        let (tx, mut rx) = SessionOutputSender::channel();
        let req = ExecRequest {
            cmd: "/definitely/not/a/real/binary".to_string(),
            args: Vec::new(),
            env: Vec::new(),
            cwd: None,
            user: None,
            tty: false,
            rows: 24,
            cols: 80,
            rlimits: Vec::new(),
        };

        // Use the process-wide manager because other tests may have already
        // started its reaper thread. A private manager cannot guard this spawn
        // from the global `waitpid(-1, ...)` owner.
        let process_manager = ProcessManager::get().expect("get process manager");
        let _session = ExecSession::spawn_pipe(
            9,
            &req,
            &[],
            tx,
            None,
            SecurityProfile::Default,
            &process_manager,
            None,
            None,
        )
        .expect("fork child");

        // Launch failures carry the typed payload so the host can render a
        // useful message + hint. The classifier maps ENOENT on the binary
        // path to `NotFound`.
        let payload = next_launch_failure(&mut rx).await;
        assert_eq!(payload.kind, ExecFailureKind::NotFound);
        assert_eq!(payload.errno, Some(libc::ENOENT));
        assert_eq!(payload.errno_name.as_deref(), Some("ENOENT"));

        // The original intent of the test: probe internals leak into
        // the error message. The format is now
        // `spawn "<cmd>": <io::Error>` from
        // `exec_failed_from_io_error`. Verify that none of the old
        // probe-detail keys snuck back into the message.
        let message = &payload.message;
        assert!(message.contains("spawn"));
        assert!(!message.contains("symlink_metadata="));
        assert!(!message.contains("metadata="));
        assert!(!message.contains("magic="));
        assert!(!message.contains("path_probe="));
        assert!(!message.contains("cwd_probe="));
        assert!(!message.contains("target_probe="));
    }

    #[tokio::test]
    async fn stalled_launch_does_not_block_other_sessions() {
        let request = |cmd: &str, args: &[&str], tty: bool| -> ExecRequest {
            serde_json::from_value(serde_json::json!({ "cmd": cmd, "args": args, "tty": tty }))
                .unwrap()
        };
        let spawn = |id, req: &ExecRequest, tx: &SessionOutputSender, placement| {
            ExecSession::spawn(
                id,
                req,
                &[],
                tx.clone(),
                None,
                SecurityProfile::Default,
                placement,
                None,
            )
            .unwrap()
        };

        for tty in [false, true] {
            // This session predates the stalled child, which therefore inherits its stdin pipe.
            let (cat_tx, mut cat_rx) = SessionOutputSender::channel();
            let mut cat = spawn(1, &request("/bin/cat", &[], false), &cat_tx, None);
            await_launch(&mut cat, &mut cat_rx).await;

            // A full pipe blocks the child's cgroup write, like a stalled mount blocks chdir.
            let (_unread, full) = pipe2(OFlag::O_CLOEXEC | OFlag::O_NONBLOCK).unwrap();
            while write_nonblocking_fd(full.as_raw_fd(), &[0; 4096]).is_ok() {}
            while write_nonblocking_fd(full.as_raw_fd(), &[0]).is_ok() {}
            assert_eq!(
                unsafe { libc::fcntl(full.as_raw_fd(), libc::F_SETFL, 0) },
                0
            );
            let (tx, mut rx) = SessionOutputSender::channel();
            let mut stalled = spawn(
                2,
                &request("/bin/true", &[], tty),
                &tx,
                Some(WorkloadPlacement::for_test(full)),
            );
            stalled.enqueue_stdin(b"held".to_vec(), None).unwrap();
            assert!(stalled.has_pending_stdin());

            // Later commands launch and exit, so neither the caller nor the reaper is blocked.
            let (next_tx, mut next_rx) = SessionOutputSender::channel();
            for next_tty in [false, true] {
                let mut next = spawn(
                    3,
                    &request("/bin/sh", &["-c", "exit 5"], next_tty),
                    &next_tx,
                    None,
                );
                await_launch(&mut next, &mut next_rx).await;
                let event = time::timeout(Duration::from_secs(5), next_rx.recv())
                    .await
                    .expect("a stalled launch must not delay another exit")
                    .unwrap();
                assert!(matches!(event.output, SessionOutput::Exited(5)));
            }

            // The stalled child must not keep the older session's stdin open.
            cat.enqueue_stdin(Vec::new(), None).unwrap();
            let event = time::timeout(Duration::from_secs(5), cat_rx.recv())
                .await
                .expect("a stalled launch must not hold another session's stdin open")
                .unwrap();
            assert!(matches!(event.output, SessionOutput::Exited(0)));

            // It never reported a launch. Killing it reports a failure, not a start and an exit.
            assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
            stalled.send_signal(libc::SIGKILL).unwrap();
            let failure = next_launch_failure(&mut rx).await;
            assert_eq!(failure.kind, ExecFailureKind::Other, "tty={tty}");
            assert_eq!(failure.stage.as_deref(), Some("launch"), "tty={tty}");
            assert!(
                failure.message.contains("before the command started"),
                "tty={tty}: {}",
                failure.message
            );
            drop(tx);
            let next = time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .expect("the launch task must finish");
            assert!(next.is_none(), "tty={tty}: event after a failed launch");
        }
    }
}
