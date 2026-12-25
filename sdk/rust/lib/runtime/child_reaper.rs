//! Unix child collection independent of the host signal handler and Tokio shutdown.

use std::io;
use std::process::Child;
use std::ptr;
use std::sync::{
    Weak,
    atomic::{AtomicPtr, AtomicU32, Ordering},
    mpsc,
};
use std::time::{Duration, Instant};

use tokio::runtime::Handle;
use tokio::sync::Mutex;

#[cfg(target_os = "linux")]
use super::child_exit::ChildExit;
use super::handle::ProcessHandle;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const POLL_INTERVAL: Duration = Duration::from_millis(250);
const ATFORK_UNREGISTERED: u32 = 0;
const ATFORK_REGISTERED: u32 = u32::MAX;

static FALLBACK: AtomicPtr<Fallback> = AtomicPtr::new(ptr::null_mut());
static ATFORK_STATE: AtomicU32 = AtomicU32::new(ATFORK_UNREGISTERED);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Published per-process fallback channel. Entries live until process exit so concurrent readers
/// never observe dangling pointers and forked children never drop an inherited parent sender.
struct Fallback {
    pid: u32,
    sender: mpsc::Sender<Work>,
}

/// Exactly one owner collects an owned child; retained observers access its existing mutex.
enum Work {
    Released(Child),
    Retained(Weak<Mutex<ProcessHandle>>),
}

/// Dropping an unpolled or cancelled task must transfer, rather than lose, its responsibility.
#[cfg(target_os = "linux")]
struct Handoff(Option<Work>);

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Work {
    fn collect(&mut self) -> bool {
        match self {
            Self::Released(child) => match child.try_wait() {
                Ok(status) => status.is_some(),
                Err(error) => {
                    tracing::warn!(%error, "failed to collect released child");
                    true
                }
            },
            Self::Retained(weak) => {
                let Some(handle) = weak.upgrade() else {
                    // Dropping ProcessHandle transfers its child to Released work.
                    return true;
                };
                let Ok(mut process) = handle.try_lock() else {
                    return false;
                };
                match process.try_wait() {
                    Ok(status) => status.is_some(),
                    Err(error) => {
                        tracing::warn!(%error, "failed to collect retained child");
                        true
                    }
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    async fn observe(&self) -> Option<ChildExit> {
        match self {
            Self::Released(child) => Some(ChildExit::observe(child.id())),
            Self::Retained(weak) => {
                let handle = weak.upgrade()?;
                let process = handle.lock().await;
                process.observe_exit()
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl Handoff {
    async fn reap(mut self) {
        let work = self.0.as_mut().expect("pending collection");
        if !work.collect() {
            let Some(mut exit) = work.observe().await else {
                self.0 = None;
                return;
            };
            loop {
                // Never hold the process mutex or a strong resource reference while waiting.
                if matches!(exit, ChildExit::Poll) {
                    // Drop hands off to the shared polling thread.
                    return;
                }
                let notified = exit.wait().await;
                if work.collect() {
                    break;
                }
                if notified {
                    // A ready pidfd stays readable. Back off if a concurrent waiter holds
                    // the mutex, rather than spinning on the already delivered readiness.
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        }
        self.0 = None;
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

#[cfg(target_os = "linux")]
impl Drop for Handoff {
    fn drop(&mut self) {
        if let Some(work) = self.0.take() {
            enqueue(work);
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(super) fn released(mut child: Child, runtime: Option<Handle>) {
    if !matches!(child.try_wait(), Ok(None)) {
        return;
    }
    // Preserve drop's pipe semantics; never keep a guest waiting for a parent pipe EOF.
    drop(child.stdin.take());
    drop(child.stdout.take());
    drop(child.stderr.take());
    schedule(Work::Released(child), runtime);
}

pub(super) fn retained(handle: Weak<Mutex<ProcessHandle>>) {
    schedule(Work::Retained(handle), Handle::try_current().ok());
}

#[cfg(target_os = "linux")]
fn schedule(work: Work, runtime: Option<Handle>) {
    let handoff = Handoff(Some(work));
    let Some(runtime) = runtime.or_else(|| Handle::try_current().ok()) else {
        return; // Handoff queues work on the process-wide fallback thread.
    };
    runtime.spawn(handoff.reap());
}

#[cfg(not(target_os = "linux"))]
fn schedule(work: Work, _runtime: Option<Handle>) {
    enqueue(work);
}

/// Ensure drop can always hand off an unreaped child, including after Tokio shuts down.
pub(super) fn prepare() -> io::Result<()> {
    fallback_sender().map(|_| ())
}

fn enqueue(work: Work) {
    let sender = match fallback_sender() {
        Ok(sender) => sender,
        Err(error) => {
            tracing::error!(%error, "failed to start child reaper");
            return;
        }
    };
    if sender.send(work).is_err() {
        tracing::error!("child reaper stopped unexpectedly");
    }
}

/// Return the published sender when `ptr` belongs to `pid`.
///
/// # Safety
///
/// `ptr` must be null or point to a valid, immutable [`Fallback`] that lives for `'static`.
unsafe fn fallback_for_pid(ptr: *mut Fallback, pid: u32) -> Option<&'static mpsc::Sender<Work>> {
    if ptr.is_null() {
        return None;
    }

    // SAFETY: Caller guarantees `ptr` is valid, immutable, and lives for `'static`.
    let entry = unsafe { &*ptr };
    (entry.pid == pid).then_some(&entry.sender)
}

fn fallback_sender() -> io::Result<&'static mpsc::Sender<Work>> {
    let pid = std::process::id();
    let current = FALLBACK.load(Ordering::Acquire);
    // SAFETY: Non-null pointers stored in `FALLBACK` are published once and live until exit.
    if let Some(sender) = unsafe { fallback_for_pid(current, pid) } {
        return Ok(sender);
    }

    register_atfork(pid);

    loop {
        let current = FALLBACK.load(Ordering::Acquire);
        // SAFETY: Non-null pointers stored in `FALLBACK` are published once and live until exit.
        if let Some(sender) = unsafe { fallback_for_pid(current, pid) } {
            return Ok(sender);
        }

        let (sender, receiver) = mpsc::channel();
        let spawn_result = std::thread::Builder::new()
            .name("msb-reaper".into())
            .spawn(move || fallback_loop(receiver));
        if let Err(error) = spawn_result {
            let latest = FALLBACK.load(Ordering::Acquire);
            // SAFETY: Non-null pointers stored in `FALLBACK` live until process exit.
            if let Some(sender) = unsafe { fallback_for_pid(latest, pid) } {
                return Ok(sender);
            }
            return Err(error);
        }

        let candidate = Box::into_raw(Box::new(Fallback { pid, sender }));
        match FALLBACK.compare_exchange(current, candidate, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                // SAFETY: `candidate` was just published and published entries live until process
                // exit.
                return Ok(&unsafe { &*candidate }.sender);
            }
            Err(_) => {
                // SAFETY: `candidate` was created in this process and never published, so dropping
                // it only disconnects the duplicate reaper thread we just spawned.
                drop(unsafe { Box::from_raw(candidate) });
            }
        }
    }
}

fn register_atfork(pid: u32) {
    if ATFORK_STATE.load(Ordering::Acquire) == ATFORK_REGISTERED {
        return;
    }

    if pid == ATFORK_UNREGISTERED || pid == ATFORK_REGISTERED {
        return;
    }

    loop {
        match ATFORK_STATE.load(Ordering::Acquire) {
            ATFORK_REGISTERED => return,
            state if state == pid => {
                // Another thread in this process is registering the handler; yield until it
                // finishes so `prepare()` does not return before the child hook is installed.
                std::thread::yield_now();
            }
            state => {
                // Either unregistered (0) or inherited mid-registration from a parent across
                // `fork()` (`state != pid`). Claim registration for the current process.
                if ATFORK_STATE
                    .compare_exchange(state, pid, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
                {
                    continue;
                }

                // SAFETY: `clear_after_fork` only performs an atomic store with no locks or
                // allocations, so it is safe to run in a forked child.
                let status = unsafe { libc::pthread_atfork(None, None, Some(clear_after_fork)) };
                if status == 0 {
                    ATFORK_STATE.store(ATFORK_REGISTERED, Ordering::Release);
                } else {
                    ATFORK_STATE.store(ATFORK_UNREGISTERED, Ordering::Release);
                    tracing::warn!(
                        error = %io::Error::from_raw_os_error(status),
                        "failed to register child reaper fork handler; falling back to pid checks \
                         (grandchild pid reuse remains possible)"
                    );
                }
                return;
            }
        }
    }
}

unsafe extern "C" fn clear_after_fork() {
    // Unpublish any inherited parent sender without dropping it (dropping a parent channel sender
    // after fork can wake the parent's parked receiver waker, aborting on macOS libdispatch).
    // Clearing here also prevents a future grandchild that reuses the parent's PID from mistaking
    // the inherited entry for its own.
    FALLBACK.store(ptr::null_mut(), Ordering::Release);
}

fn fallback_loop(receiver: mpsc::Receiver<Work>) {
    let mut pending = Vec::new();
    loop {
        if pending.is_empty() {
            let Ok(work) = receiver.recv() else { return };
            pending.push(work);
        }
        pending.retain_mut(|work| !work.collect());
        if pending.is_empty() {
            continue;
        }
        // One timer for the entire fallback population; arrivals do not accelerate polling.
        let deadline = Instant::now() + POLL_INTERVAL;
        loop {
            match receiver.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(work) => pending.push(work),
                Err(mpsc::RecvTimeoutError::Timeout) => break,
                Err(mpsc::RecvTimeoutError::Disconnected) => return,
            }
            if Instant::now() >= deadline {
                break;
            }
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests;
