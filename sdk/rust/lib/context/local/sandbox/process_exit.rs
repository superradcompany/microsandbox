//! Linux process-wide exit barrier, without reaping or following a recycled PID.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Pins the departing runtime, not a shared disk which another sandbox may acquire next.
pub(super) enum RuntimeExit {
    Legacy(OwnedFd),
    Supervised(Box<microsandbox_runtime::supervised_host::HostRunExit>),
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl RuntimeExit {
    /// Prefer durable exact-birth ownership for prepared runs. An invalid host witness is
    /// never retried using the legacy procfs descriptor path, which jailed runtimes close.
    pub(super) async fn capture_selected(
        db: &microsandbox_db::DbWriteConnection,
        sandbox_id: i32,
        sandbox_name: &str,
        run_id: Option<i32>,
        pid: Option<i32>,
        lifecycle: &Path,
    ) -> std::io::Result<Option<Self>> {
        if let Some(owner) = microsandbox_runtime::supervised_host::capture_host_exit(
            db,
            sandbox_id,
            sandbox_name,
            run_id,
            pid,
        )
        .await
        .map_err(|error| std::io::Error::other(error.to_string()))?
        {
            return Ok(Some(Self::Supervised(Box::new(owner))));
        }
        Self::capture_for_run(pid, lifecycle, run_id)
    }

    /// The caller holds the sandbox transition guard across selection and dispatch.
    #[cfg(test)]
    pub(super) fn capture(pid: Option<i32>, lifecycle: &Path) -> std::io::Result<Option<Self>> {
        Self::capture_for_run(pid, lifecycle, None)
    }

    pub(super) fn capture_for_run(
        pid: Option<i32>,
        lifecycle: &Path,
        run_id: Option<i32>,
    ) -> std::io::Result<Option<Self>> {
        let Some(pid) = pid.filter(|pid| *pid > 0) else {
            return Ok(None);
        };
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if fd < 0 {
            let error = std::io::Error::last_os_error();
            return if pidfd_open_absent(error.raw_os_error()) {
                Ok(None)
            } else {
                Err(error)
            };
        }
        // pidfd_open sets CLOEXEC. Neither this handle nor disk descriptors are retained
        // after the stop future finishes, and observing exit never steals Child's wait status.
        let process = Self::Legacy(unsafe { OwnedFd::from_raw_fd(fd as i32) });
        let inherited = format!(
            "/proc/{pid}/fd/{}",
            microsandbox_runtime::vm::LIFECYCLE_LOCK_FD
        );
        let actual = match std::fs::metadata(inherited) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                // Linux marks exiting and zombie tasks non-dumpable once exit_mm()
                // clears task->mm, so /proc/<pid>/fd returns EACCES until reaped.
                // A pidfd that already reports exit cannot be a live foreign owner.
                if process.has_exited()? {
                    return Ok(None);
                }
                // Pin first, then ask the kernel who owns the selected run. PID
                // recycling during the lookup leaves the original pidfd dead.
                if let Some(id) = run_id
                    && microsandbox_runtime::ipc::run_owner_pid(lifecycle, id)? == Some(pid)
                    && !process.has_exited()?
                {
                    return Ok(Some(process));
                }
                if process.has_exited()? {
                    return Ok(None);
                }
                return Err(error);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let expected = match std::fs::metadata(lifecycle) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        // A stale catalog PID can point to an unrelated process. Require the runtime's
        // inherited lifecycle file, not just a live PID or a terminal database row.
        if (actual.dev(), actual.ino()) != (expected.dev(), expected.ino()) {
            return Ok(None);
        }
        Ok(Some(process))
    }

    pub(super) fn has_exited(&self) -> std::io::Result<bool> {
        let Self::Legacy(process) = self else {
            let Self::Supervised(owner) = self else {
                unreachable!()
            };
            return owner.has_exited();
        };
        let mut poll = libc::pollfd {
            fd: process.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut poll, 1, 0) } < 0 {
            let error = std::io::Error::last_os_error();
            return if error.kind() == std::io::ErrorKind::Interrupted {
                Ok(false)
            } else {
                Err(error)
            };
        }
        if poll.revents & libc::POLLNVAL != 0 {
            return Err(std::io::Error::other("invalid runtime exit handle"));
        }
        // A process pidfd becomes readable only once the entire thread group has exited;
        // the leader becoming a zombie is insufficient while workers release shared files.
        Ok(poll.revents & (libc::POLLIN | libc::POLLHUP) != 0)
    }

    pub(super) fn send_signal(&self, signal: libc::c_int) -> std::io::Result<bool> {
        let Self::Legacy(pidfd) = self else {
            let Self::Supervised(owner) = self else {
                unreachable!()
            };
            if signal == libc::SIGKILL {
                owner.kill()?;
                return Ok(true);
            }
            return owner.signal_runtime(signal);
        };
        let result = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd.as_raw_fd(),
                signal,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        if result < 0 {
            let error = std::io::Error::last_os_error();
            return if error.raw_os_error() == Some(libc::ESRCH) {
                Ok(false)
            } else {
                Err(error)
            };
        }
        Ok(true)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Classify `pidfd_open(pid, 0)` failures that mean no pinned process handle is
/// available: the process exited (`ESRCH`), the PID was recycled to a
/// non-leader thread (`EINVAL` on Linux < 6.9, `ENOENT` on Linux >= 6.9), the
/// kernel precedes Linux 5.3 (`ENOSYS`), or seccomp/LSM blocked the syscall
/// (`EPERM`; `pidfd_open` performs no UID or ptrace check). Callers then fall
/// back to the lifecycle lock and independent ownership checks.
fn pidfd_open_absent(errno: Option<i32>) -> bool {
    matches!(
        errno,
        Some(libc::ESRCH | libc::ENOSYS | libc::EINVAL | libc::ENOENT | libc::EPERM)
    )
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    use super::super::signal_tests::{child_lines, cleanup_child, expect_line, wait_child};
    use super::*;

    fn lock_disk(path: &Path) -> std::io::Result<std::fs::File> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)?;
        if !microsandbox_utils::process_lock::try_lock_exclusive(&file)? {
            return Err(std::io::ErrorKind::WouldBlock.into());
        }
        Ok(file)
    }

    extern "C" fn exit_leader_only(_: libc::c_int) {
        // Test subprocess only: leave its test worker alive with the shared file table.
        unsafe { libc::syscall(libc::SYS_exit, 0) };
    }

    #[test]
    fn exit_barrier_child() {
        if std::env::var_os("MSB_EXIT_BARRIER_CHILD").is_none() {
            return;
        }
        let mut byte = [0];
        println!("ready");
        std::io::stdout().flush().unwrap();
        std::io::stdin().read_exact(&mut byte).unwrap();
        unsafe {
            libc::signal(
                libc::SIGUSR2,
                exit_leader_only as *const () as libc::sighandler_t,
            );
            libc::syscall(
                libc::SYS_tgkill,
                libc::getpid(),
                libc::getpid(),
                libc::SIGUSR2,
            );
        }
        // Release lifecycle ownership while deliberately retaining the disk and process.
        unsafe { libc::close(microsandbox_runtime::vm::LIFECYCLE_LOCK_FD) };
        println!("lifecycle-released");
        std::io::stdout().flush().unwrap();
        std::io::stdin().read_exact(&mut byte).unwrap();
        unsafe { libc::close(100) };
        println!("disk-released");
        std::io::stdout().flush().unwrap();
        std::io::stdin().read_exact(&mut byte).unwrap();
        std::process::exit(0);
    }

    #[test]
    fn exit_barrier_ignores_next_disk_owner_and_does_not_reap() {
        // Other parallel tests fork while this launcher holds the flock descriptors.
        // Even CLOEXEC descriptors stay open in those children until exec, racing
        // the assertion that the selected runtime released the last lock reference.
        if std::env::var_os("MSB_EXIT_BARRIER_LAUNCHER").is_none() {
            let output = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "context::local::sandbox::process_exit::tests::exit_barrier_ignores_next_disk_owner_and_does_not_reap", "--nocapture"])
                .env("MSB_EXIT_BARRIER_LAUNCHER", "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let home = tempfile::tempdir().unwrap();
        let lifecycle =
            microsandbox_runtime::ipc::acquire_lifecycle_guard(home.path(), "exit").unwrap();
        let disk = tempfile::NamedTempFile::new().unwrap();
        let lock = lock_disk(disk.path()).unwrap();
        let lifecycle_fd = lifecycle.as_raw_fd();
        let disk_fd = lock.as_raw_fd();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "context::local::sandbox::process_exit::tests::exit_barrier_child",
                "--nocapture",
                // Pretty serial test output prefixes the child's first handshake line.
                "--format",
                "terse",
            ])
            .env("MSB_EXIT_BARRIER_CHILD", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        unsafe {
            command.pre_exec(move || {
                // Spare copies avoid colliding with source descriptors in busy test processes.
                let lifecycle_copy = libc::fcntl(lifecycle_fd, libc::F_DUPFD_CLOEXEC, 200);
                if lifecycle_copy < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let disk_copy = libc::fcntl(disk_fd, libc::F_DUPFD_CLOEXEC, 200);
                if disk_copy < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::dup2(lifecycle_copy, microsandbox_runtime::vm::LIFECYCLE_LOCK_FD) < 0
                    || libc::dup2(disk_copy, 100) < 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = scopeguard::guard(command.spawn().unwrap(), |mut child| {
            // A failed assertion must not leave a helper holding inherited disk locks.
            cleanup_child(&mut child);
        });
        let lines = child_lines(child.stdout.take().unwrap());
        let wait_line = |expected: &str| expect_line(&lines, expected);
        wait_line("ready");
        let barrier = RuntimeExit::capture(
            Some(child.id() as i32),
            &microsandbox_runtime::ipc::lifecycle_lock_path(home.path(), "exit"),
        )
        .unwrap()
        .unwrap();
        drop(lock);
        drop(lifecycle);
        child.stdin.as_mut().unwrap().write_all(b"l").unwrap();
        wait_line("lifecycle-released");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while microsandbox_utils::process::pid_is_alive(child.id() as i32) {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(!barrier.has_exited().unwrap());
        let ownership =
            microsandbox_runtime::ipc::try_acquire_lifecycle_guard(home.path(), "exit").unwrap();
        assert!(ownership.is_some());
        assert!(lock_disk(disk.path()).is_err());
        child.stdin.as_mut().unwrap().write_all(b"d").unwrap();
        wait_line("disk-released");
        let next_owner = lock_disk(disk.path()).unwrap();
        assert!(!barrier.has_exited().unwrap());
        child.stdin.take().unwrap().write_all(b"x").unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !barrier.has_exited().unwrap() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(
            wait_child(&mut child).success(),
            "exit observation must not reap Child"
        );
        // Completion is independent of this new owner's continuing exclusive attachment.
        assert!(lock_disk(disk.path()).is_err());
        drop(next_owner);
    }

    #[test]
    fn stale_pid_without_matching_lifecycle_is_not_followed() {
        let home = tempfile::tempdir().unwrap();
        let _owner =
            microsandbox_runtime::ipc::acquire_lifecycle_guard(home.path(), "stale").unwrap();
        assert!(
            RuntimeExit::capture(
                Some(std::process::id() as i32),
                &microsandbox_runtime::ipc::lifecycle_lock_path(home.path(), "stale")
            )
            .unwrap()
            .is_none()
        );
        assert!(RuntimeExit::capture(None, home.path()).unwrap().is_none());
    }

    #[test]
    fn send_signal_targets_only_the_captured_process() {
        let home = tempfile::tempdir().unwrap();
        let lifecycle =
            microsandbox_runtime::ipc::acquire_lifecycle_guard(home.path(), "signal").unwrap();
        let lifecycle_fd = lifecycle.as_raw_fd();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "context::local::sandbox::process_exit::tests::exit_barrier_child",
                "--nocapture",
            ])
            .env("MSB_EXIT_BARRIER_CHILD", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        unsafe {
            command.pre_exec(move || {
                let copy = libc::fcntl(lifecycle_fd, libc::F_DUPFD_CLOEXEC, 200);
                if copy < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::dup2(copy, microsandbox_runtime::vm::LIFECYCLE_LOCK_FD) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = scopeguard::guard(command.spawn().unwrap(), |mut child| {
            cleanup_child(&mut child);
        });
        let lines = child_lines(child.stdout.take().unwrap());
        let wait_line = |expected: &str| expect_line(&lines, expected);
        wait_line("ready");
        let barrier = RuntimeExit::capture(
            Some(child.id() as i32),
            &microsandbox_runtime::ipc::lifecycle_lock_path(home.path(), "signal"),
        )
        .unwrap()
        .unwrap();
        child.stdin.as_mut().unwrap().write_all(b"l").unwrap();
        wait_line("lifecycle-released");
        child.stdin.as_mut().unwrap().write_all(b"d").unwrap();
        wait_line("disk-released");
        // The helper keeps its worker alive until this final handshake byte.
        child.stdin.take().unwrap().write_all(b"x").unwrap();
        assert!(wait_child(&mut child).success());
        assert!(!barrier.send_signal(libc::SIGKILL).unwrap());
    }

    #[test]
    fn capture_treats_unavailable_pidfd_as_absent() {
        assert!(super::pidfd_open_absent(Some(libc::ENOSYS)));
        assert!(super::pidfd_open_absent(Some(libc::ESRCH)));
        assert!(super::pidfd_open_absent(Some(libc::EINVAL)));
        assert!(super::pidfd_open_absent(Some(libc::ENOENT)));
        assert!(super::pidfd_open_absent(Some(libc::EPERM)));
        assert!(!super::pidfd_open_absent(Some(libc::EMFILE)));
        assert!(!super::pidfd_open_absent(None));
    }

    #[test]
    fn capture_treats_non_leader_tid_as_absent() {
        let home = tempfile::tempdir().unwrap();
        let lifecycle = microsandbox_runtime::ipc::lifecycle_lock_path(home.path(), "tid");
        let (tx, rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let tid = unsafe { libc::syscall(libc::SYS_gettid) as i32 };
            tx.send(tid).unwrap();
            let _ = done_rx.recv();
        });
        let tid = rx.recv().unwrap();
        let result = RuntimeExit::capture(Some(tid), &lifecycle);
        let _ = done_tx.send(());
        worker.join().unwrap();
        assert!(result.unwrap().is_none());
    }

    #[test]
    fn capture_treats_zombie_with_denied_procfs_as_exited() {
        let home = tempfile::tempdir().unwrap();
        let lifecycle = microsandbox_runtime::ipc::lifecycle_lock_path(home.path(), "zombie");
        drop(microsandbox_runtime::ipc::acquire_lifecycle_guard(home.path(), "zombie").unwrap());
        let mut child = scopeguard::guard(
            Command::new("sh")
                .args(["-c", "exit 0"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
            |mut child| cleanup_child(&mut child),
        );
        let pid = child.id() as i32;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while microsandbox_utils::process::pid_is_zombie(pid) != Some(true) {
            assert!(
                std::time::Instant::now() < deadline,
                "child {pid} did not become a zombie"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }

        std::thread::spawn(move || {
            let descriptor = format!(
                "/proc/{pid}/fd/{}",
                microsandbox_runtime::vm::LIFECYCLE_LOCK_FD
            );
            if unsafe { libc::geteuid() } != 0 {
                if !matches!(
                    std::fs::metadata(&descriptor),
                    Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied
                ) {
                    // Privileged CI runners bypass dumpability; drop capabilities on this
                    // disposable thread so /proc/<pid>/fd reports the unprivileged EACCES.
                    let header = [0x2008_0522_u32, 0];
                    let empty_sets = [0_u32; 6];
                    assert_eq!(
                        unsafe {
                            libc::syscall(libc::SYS_capset, header.as_ptr(), empty_sets.as_ptr())
                        },
                        0
                    );
                }
                assert_eq!(
                    std::fs::metadata(&descriptor).unwrap_err().kind(),
                    std::io::ErrorKind::PermissionDenied
                );
            }
            assert!(
                RuntimeExit::capture_for_run(Some(pid), &lifecycle, Some(1))
                    .unwrap()
                    .is_none()
            );
        })
        .join()
        .unwrap();
        assert!(wait_child(&mut child).success());
    }
}
