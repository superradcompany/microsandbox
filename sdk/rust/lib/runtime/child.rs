//! One child owner for ordinary launches and PID-preserving jailed launches.

use std::io;
use std::process::ExitStatus;

use tokio::process::ChildStdout;

use super::child_process::Child;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

pub(crate) enum RuntimeChild {
    Direct(Child),
    #[cfg(target_os = "linux")]
    Jailed {
        child: microsandbox_jailer::JailedChild,
        broker: microsandbox_jailer::JailedChild,
        broker_ready: tokio::io::unix::AsyncFd<std::fs::File>,
        expected: [u8; 88],
        readiness: tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>,
        // The exact cgroup and staging pins outlive every pending child wait. Once committed,
        // durable host reconciliation owns removal; dropping an SDK handle does not remove them.
        _resources: Box<super::jail::JailResources>,
    },
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl RuntimeChild {
    #[cfg(target_os = "linux")]
    pub(crate) fn jailed(
        child: microsandbox_jailer::JailedChild,
        broker: microsandbox_jailer::JailedChild,
        ready: std::fs::File,
        expected: [u8; 88],
        resources: super::jail::JailResources,
    ) -> io::Result<Self> {
        // Register a duplicate of the *same* pidfd, never reopen the numeric PID. If reactor
        // registration fails, the launcher's drop guard still kills and reaps this child.
        let descriptor = child.pidfd().try_clone_to_owned()?;
        // SAFETY: pidfds are pollable process-identity objects. We never perform blocking I/O
        // on this descriptor or replace its underlying object while registered.
        let readiness =
            unsafe { tokio::io::unix::AsyncFd::register(descriptor) }.map_err(io::Error::from)?;
        Ok(Self::Jailed {
            child,
            broker,
            broker_ready: unsafe { tokio::io::unix::AsyncFd::register(ready) }
                .map_err(io::Error::from)?,
            expected,
            readiness,
            _resources: Box::new(resources),
        })
    }

    /// The child cannot leave its setup gate before cancellation and durable ownership exist.
    #[cfg(target_os = "linux")]
    pub(crate) fn broker_id(&self) -> Option<u32> {
        match self {
            Self::Direct(_) => None,
            Self::Jailed { broker, .. } => Some(broker.id()),
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) async fn release_setup(&mut self) -> io::Result<()> {
        match self {
            Self::Direct(_) => Ok(()),
            Self::Jailed {
                child,
                broker,
                broker_ready,
                expected,
                ..
            } => {
                use std::io::Read;
                broker.release_setup()?;
                let mut bytes = [0; 89];
                let mut offset = 0;
                loop {
                    let n = broker_ready
                        .async_io(tokio::io::Interest::READABLE, |mut file| {
                            file.read(&mut bytes[offset..])
                        })
                        .await?;
                    if n == 0 {
                        break;
                    }
                    offset += n;
                    if offset == bytes.len() {
                        return Err(io::Error::other("oversized jail broker receipt"));
                    }
                }
                if &bytes[..offset] != expected.as_slice() || broker.try_wait()?.is_some() {
                    return Err(io::Error::other(
                        "jail broker did not confirm this boot and policy",
                    ));
                }
                child.release_setup()
            }
        }
    }

    pub(crate) fn id(&self) -> Option<u32> {
        match self {
            Self::Direct(child) => child.id(),
            #[cfg(target_os = "linux")]
            Self::Jailed { child, .. } => Some(child.id()),
        }
    }

    pub(crate) fn take_stdout(&mut self) -> Option<ChildStdout> {
        match self {
            Self::Direct(child) => child.stdout.take(),
            // Jailed launches always use their admitted startup pipe. There is deliberately
            // no inherited ambient stdout fallback across the private-root boundary.
            #[cfg(target_os = "linux")]
            Self::Jailed { .. } => None,
        }
    }

    #[cfg(windows)]
    pub(crate) fn take_stdin(&mut self) -> Option<tokio::process::ChildStdin> {
        match self {
            Self::Direct(child) => child.stdin.take(),
            #[cfg(target_os = "linux")]
            Self::Jailed { .. } => None,
        }
    }

    #[cfg(windows)]
    pub(crate) fn raw_handle(&self) -> Option<std::os::windows::io::RawHandle> {
        match self {
            Self::Direct(child) => child.raw_handle(),
        }
    }

    pub(crate) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        match self {
            Self::Direct(child) => child.try_wait(),
            #[cfg(target_os = "linux")]
            Self::Jailed { child, .. } => child.try_wait(),
        }
    }

    pub(crate) async fn wait(&mut self) -> io::Result<ExitStatus> {
        match self {
            Self::Direct(child) => child.wait().await,
            #[cfg(target_os = "linux")]
            Self::Jailed {
                child, readiness, ..
            } => loop {
                if let Some(status) = child.try_wait()? {
                    return Ok(status);
                }
                // Cancellation drops only this readiness future, not wait ownership. A later
                // waiter can reap the same child; ProcessHandle's startup guard remains armed.
                let mut ready = readiness.readable().await?;
                if let Some(status) = child.try_wait()? {
                    return Ok(status);
                }
                ready.clear_ready();
            },
        }
    }

    pub(crate) fn start_kill(&mut self) -> io::Result<()> {
        match self {
            Self::Direct(child) => child.start_kill(),
            #[cfg(target_os = "linux")]
            Self::Jailed { child, .. } => child.signal(libc::SIGKILL),
        }
    }

    #[cfg(unix)]
    pub(crate) fn signal(&self, signal: nix::sys::signal::Signal) -> io::Result<()> {
        match self {
            Self::Direct(child) => match child.id() {
                Some(pid) => nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid as i32), signal)
                    .map_err(io::Error::from),
                None => Ok(()),
            },
            #[cfg(target_os = "linux")]
            Self::Jailed { child, .. } => child.signal(signal as i32),
        }
    }

    pub(crate) fn detach_on_drop(&mut self) {
        #[cfg(target_os = "linux")]
        if let Self::Jailed { child, broker, .. } = self {
            child.detach_on_drop();
            broker.detach_on_drop();
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl From<Child> for RuntimeChild {
    fn from(child: Child) -> Self {
        Self::Direct(child)
    }
}
