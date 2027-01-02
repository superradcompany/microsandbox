//! Exit notification for an owned, unreaped child, independent of SIGCHLD.

#[cfg(target_os = "linux")]
use std::io;
#[cfg(target_os = "linux")]
use std::os::fd::{FromRawFd, OwnedFd};
use std::time::Duration;

#[cfg(target_os = "linux")]
use tokio::io::unix::AsyncFd;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

pub(super) enum ChildExit {
    #[cfg(target_os = "linux")]
    Pidfd(AsyncFd<OwnedFd>),
    Poll,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl ChildExit {
    /// A jailed child already has an identity handle. Never reopen it by numeric PID.
    #[cfg(target_os = "linux")]
    pub(super) fn from_pidfd(pidfd: std::os::fd::BorrowedFd<'_>) -> Self {
        let fd = pidfd
            .try_clone_to_owned()
            .ok()
            .and_then(|owned| unsafe { AsyncFd::register(owned).ok() });
        match fd {
            Some(fd) => Self::Pidfd(fd),
            None => Self::Poll,
        }
    }

    /// Holding the child across registration prevents reuse of its PID before reaping.
    #[cfg(target_os = "linux")]
    pub(super) fn observe(pid: u32) -> Self {
        // Test-only fault injection exercises old kernels and blocked pidfd syscalls.
        #[cfg(test)]
        if std::env::var("MSB_TEST_REAP_POLL").as_deref() == Ok("1") {
            return Self::Poll;
        }
        let descriptor = (|| -> io::Result<_> {
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: pidfd_open returned a fresh descriptor. OwnedFd moves into
            // AsyncFd and keeps the same descriptor open until deregistration.
            unsafe { AsyncFd::register(OwnedFd::from_raw_fd(fd as i32)) }.map_err(io::Error::from)
        })();
        match descriptor {
            Ok(fd) => Self::Pidfd(fd),
            Err(error) => {
                tracing::debug!(pid, %error, "falling back to periodic child exit checks");
                Self::Poll
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub(super) fn observe(_pid: u32) -> Self {
        Self::Poll
    }

    /// After a wakeup, the owner calls try_wait on the original child. On
    /// kernels without pidfds, pending waits and detached observers use periodic checks.
    /// Returns true for pidfd readiness, false for a polling interval.
    pub(super) async fn wait(&mut self) -> bool {
        #[cfg(target_os = "linux")]
        if let Self::Pidfd(fd) = self {
            if let Ok(mut ready) = fd.readable().await {
                // A pidfd stays readable after exit. Keep the notification across
                // retries if a waiter holds the process lock during collection.
                ready.retain_ready();
                return true;
            }
            *self = Self::Poll;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
        false
    }
}
