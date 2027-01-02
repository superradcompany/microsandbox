#[cfg(target_os = "linux")]
use std::future::Future;
use std::io;
use std::process::{Command as StdCommand, Stdio};
use std::ptr;
#[cfg(target_os = "linux")]
use std::sync::Arc;
use std::sync::{atomic::Ordering, mpsc};
#[cfg(target_os = "linux")]
use std::task::{Context, Wake, Waker};
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::sys::signal::{Signal, kill};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::Pid;
#[cfg(target_os = "linux")]
use tokio::process::Command;
#[cfg(target_os = "linux")]
use tokio::sync::{Mutex, Notify};
#[cfg(target_os = "linux")]
use tokio::time::timeout;

use super::{
    ATFORK_REGISTERED, ATFORK_STATE, FALLBACK, Fallback, fallback_for_pid, prepare, released,
};
#[cfg(target_os = "linux")]
use super::{Handoff, ProcessHandle, Work};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const ISOLATED_FORK_ENV: &str = "MSB_CHILD_REAPER_ISOLATED_FORK_TEST";

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Drive the reaper separately from the caller so cancellation can occur exactly
/// after its exit notification, while the caller still holds the process mutex.
#[cfg(target_os = "linux")]
struct ReaperWake(Notify);

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

#[cfg(target_os = "linux")]
impl Wake for ReaperWake {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn wait_until_reaped(pid: u32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        // Inspect the child with `WNOWAIT` so this probe never reaps the zombie itself and only
        // observes children of the current process (immune to unrelated PID reuse).
        // SAFETY: `siginfo_t` is a C struct that accepts zero-initialization before `waitid`.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: `info` is a valid out-pointer for `waitid` on the current process's child `pid`.
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if rc == -1 {
            match io::Error::last_os_error().raw_os_error() {
                Some(libc::ECHILD) => return true,
                Some(libc::EINTR) => continue,
                _ => return false,
            }
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Re-execute `test_name` inside a fresh single-threaded test binary before calling `fork()`, so
/// sibling unit tests mutating process-wide locks (such as std's `ENV_LOCK`) cannot stall the
/// forked child.
fn run_isolated_fork_test(test_name: &str, body: impl FnOnce()) {
    if std::env::var_os(ISOLATED_FORK_ENV).is_some() {
        body();
        return;
    }

    let exe = std::env::current_exe().expect("locate current test binary");
    let output = StdCommand::new(exe)
        .arg("--exact")
        .arg(test_name)
        .arg("--test-threads=1")
        .arg("--nocapture")
        .env(ISOLATED_FORK_ENV, "1")
        .output()
        .expect("spawn isolated fork test subprocess");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "isolated fork test {test_name} failed ({:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    assert!(
        stdout.contains("1 passed"),
        "isolated fork test {test_name} did not run exactly 1 test:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

fn run_in_forked_child(child_fn: impl FnOnce() -> i32) -> WaitStatus {
    // SAFETY: Invoked inside `run_isolated_fork_test` with no concurrent sibling tests; the child
    // executes `child_fn` and terminates via `_exit` without returning to the test harness.
    let fork_result = unsafe { libc::fork() };
    assert!(
        fork_result >= 0,
        "fork failed: {}",
        io::Error::last_os_error()
    );
    if fork_result == 0 {
        let code = child_fn();
        // SAFETY: Immediate process termination in forked child avoids running parent destructors
        // or returning into the test runner.
        unsafe { libc::_exit(code) };
    }

    let child_pid = Pid::from_raw(fork_result);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match waitpid(child_pid, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::StillAlive) => {
                if Instant::now() >= deadline {
                    let _ = kill(child_pid, Signal::SIGKILL);
                    let _ = waitpid(child_pid, None);
                    panic!("forked child {fork_result} timed out");
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Ok(status) => return status,
            Err(Errno::EINTR) => continue,
            Err(error) => panic!("waitpid({fork_result}) failed: {error}"),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(target_os = "linux")]
#[tokio::test]
async fn cancelled_wait_after_exit_still_reaps_retained_child() {
    let mut child = crate::runtime::child_process::spawn_kill_on_drop(
        Command::new("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null()),
    )
    .unwrap();
    let stdin = child.stdin.take().unwrap();
    let pid = child.id().unwrap();
    let mut process = ProcessHandle::new(pid, "cancel-at-exit".into(), child, vec![], None, None);
    process.disarm().unwrap();
    let handle = Arc::new(Mutex::new(process));

    let wake = Arc::new(ReaperWake(Notify::new()));
    let waker = Waker::from(wake.clone());
    let mut reaper = Box::pin(Handoff(Some(Work::Retained(Arc::downgrade(&handle)))).reap());
    assert!(
        reaper
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );

    // Poll the same lock-and-wait operation as Sandbox::wait(), then suspend the caller.
    let mut waiter = Box::pin(async { handle.lock().await.wait().await });
    assert!(
        waiter
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    drop(stdin);
    let deadline = Duration::from_secs(5);
    timeout(deadline, wake.0.notified())
        .await
        .expect("reaper never woke");
    assert!(handle.try_lock().is_err());
    assert!(
        reaper
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    drop(waiter);

    timeout(deadline, reaper)
        .await
        .expect("cancelled waiter left the reaper stuck");
    assert_eq!(
        waitpid(Pid::from_raw(pid as i32), Some(WaitPidFlag::WNOHANG)),
        Err(Errno::ECHILD)
    );
    assert!(handle.lock().await.wait().await.unwrap().success());
}

#[test]
fn fallback_for_pid_ignores_null_and_foreign_pid() {
    let current_pid = std::process::id();
    let foreign_pid = current_pid.wrapping_add(1).max(1);
    // SAFETY: Null pointer is explicitly permitted by `fallback_for_pid`.
    assert!(unsafe { fallback_for_pid(ptr::null_mut(), current_pid) }.is_none());

    let (sender, _receiver) = mpsc::channel();
    let entry = Box::into_raw(Box::new(Fallback {
        pid: foreign_pid,
        sender,
    }));

    // SAFETY: `entry` is valid and immutable for the duration of these assertions and the returned
    // references are not retained past `Box::from_raw` below.
    assert!(unsafe { fallback_for_pid(entry, current_pid) }.is_none());
    assert!(unsafe { fallback_for_pid(entry, foreign_pid) }.is_some());

    // SAFETY: `entry` was created locally, never published to `FALLBACK`, and no references remain.
    drop(unsafe { Box::from_raw(entry) });
}

#[test]
fn forked_child_clears_inherited_fallback_and_reaps_with_own_thread() {
    run_isolated_fork_test(
        "runtime::child_reaper::tests::forked_child_clears_inherited_fallback_and_reaps_with_own_thread",
        || {
            prepare().unwrap();
            let parent_ptr = FALLBACK.load(Ordering::Acquire);
            assert!(!parent_ptr.is_null());
            assert_eq!(ATFORK_STATE.load(Ordering::Acquire), ATFORK_REGISTERED);

            let status = run_in_forked_child(|| {
                if !FALLBACK.load(Ordering::Acquire).is_null() {
                    return 10;
                }

                if prepare().is_err() {
                    return 11;
                }

                let child_ptr = FALLBACK.load(Ordering::Acquire);
                if child_ptr.is_null() || child_ptr == parent_ptr {
                    return 12;
                }

                // SAFETY: `child_ptr` was just published by `prepare()` in this child process.
                if unsafe { &*child_ptr }.pid != std::process::id() {
                    return 13;
                }

                let Ok(grandchild) = StdCommand::new("cat")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .spawn()
                else {
                    return 14;
                };
                let grandchild_pid = grandchild.id();
                released(grandchild, None);

                if wait_until_reaped(grandchild_pid, Duration::from_secs(5)) {
                    0
                } else {
                    15
                }
            });

            assert!(
                matches!(status, WaitStatus::Exited(_, 0)),
                "expected forked child to exit 0, got {status:?}"
            );
            assert_eq!(FALLBACK.load(Ordering::Acquire), parent_ptr);
        },
    );
}

#[test]
fn forked_child_lazily_starts_reaper_on_enqueue_without_prepare() {
    run_isolated_fork_test(
        "runtime::child_reaper::tests::forked_child_lazily_starts_reaper_on_enqueue_without_prepare",
        || {
            prepare().unwrap();

            let status = run_in_forked_child(|| {
                if !FALLBACK.load(Ordering::Acquire).is_null() {
                    return 20;
                }

                let Ok(grandchild) = StdCommand::new("cat")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .spawn()
                else {
                    return 21;
                };
                let grandchild_pid = grandchild.id();
                released(grandchild, None);

                let child_ptr = FALLBACK.load(Ordering::Acquire);
                if child_ptr.is_null() {
                    return 22;
                }

                // SAFETY: `child_ptr` was published in this child process by `released()`.
                if unsafe { &*child_ptr }.pid != std::process::id() {
                    return 23;
                }

                if wait_until_reaped(grandchild_pid, Duration::from_secs(5)) {
                    0
                } else {
                    24
                }
            });

            assert!(
                matches!(status, WaitStatus::Exited(_, 0)),
                "expected forked child to exit 0, got {status:?}"
            );
        },
    );
}

#[test]
fn forked_child_replaces_stale_pid_entry_without_dropping_or_sending() {
    run_isolated_fork_test(
        "runtime::child_reaper::tests::forked_child_replaces_stale_pid_entry_without_dropping_or_sending",
        || {
            prepare().unwrap();
            let parent_pid = std::process::id();

            let status = run_in_forked_child(|| {
                // Simulate a stale inherited entry that was not cleared by `pthread_atfork` (for
                // example, if registration had failed or `fork` was invoked via raw syscall).
                let (stale_sender, stale_receiver) = mpsc::channel();
                let stale_ptr = Box::into_raw(Box::new(Fallback {
                    pid: parent_pid,
                    sender: stale_sender,
                }));
                FALLBACK.store(stale_ptr, Ordering::Release);

                if prepare().is_err() {
                    return 30;
                }

                let child_ptr = FALLBACK.load(Ordering::Acquire);
                if child_ptr.is_null() || child_ptr == stale_ptr {
                    return 31;
                }

                let Ok(grandchild) = StdCommand::new("cat")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .spawn()
                else {
                    return 32;
                };
                let grandchild_pid = grandchild.id();
                released(grandchild, None);

                if !wait_until_reaped(grandchild_pid, Duration::from_secs(5)) {
                    return 33;
                }

                // The stale entry must neither be sent on nor dropped (`TryRecvError::Empty`
                // proves the sender is still alive and unused).
                if !matches!(stale_receiver.try_recv(), Err(mpsc::TryRecvError::Empty)) {
                    return 34;
                }

                0
            });

            assert!(
                matches!(status, WaitStatus::Exited(_, 0)),
                "expected forked child to exit 0, got {status:?}"
            );
        },
    );
}
