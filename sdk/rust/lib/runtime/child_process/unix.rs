//! Unix process ownership. Tokio still provides async pipe I/O, but never owns the child.

use std::io;
use std::process::{Child as StdChild, Command, ExitStatus};

use tokio::process::{ChildStdin, ChildStdout};
use tokio::runtime::Handle;

use crate::runtime::{child_exit::ChildExit, child_reaper};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

pub(crate) struct Child {
    process: Option<StdChild>,
    status: Option<ExitStatus>,
    kill_on_drop: bool,
    runtime: Option<Handle>,
    pub(crate) stdin: Option<ChildStdin>,
    pub(crate) stdout: Option<ChildStdout>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Child {
    pub(super) fn spawn(command: &mut Command, kill_on_drop: bool) -> io::Result<Self> {
        child_reaper::prepare()?;
        let mut child = Self {
            process: Some(command.spawn()?),
            status: None,
            // Kill and collect even if registering an async pipe fails after spawn.
            kill_on_drop: true,
            runtime: Handle::try_current().ok(),
            stdin: None,
            stdout: None,
        };
        let process = child.process.as_mut().expect("newly spawned child");
        child.stdin = process.stdin.take().map(ChildStdin::from_std).transpose()?;
        child.stdout = process
            .stdout
            .take()
            .map(ChildStdout::from_std)
            .transpose()?;
        child.kill_on_drop = kill_on_drop;
        Ok(child)
    }

    pub(crate) fn id(&self) -> Option<u32> {
        self.process.as_ref().map(StdChild::id)
    }

    pub(crate) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        let Some(process) = &mut self.process else {
            return self
                .status
                .map(Some)
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ECHILD));
        };
        match process.try_wait() {
            Ok(Some(status)) => {
                self.status = Some(status);
                self.process = None;
                Ok(Some(status))
            }
            Err(error) if error.raw_os_error() == Some(libc::ECHILD) => {
                // Another waiter collected the child. Its old PID no longer identifies it.
                self.process = None;
                Err(error)
            }
            result => result,
        }
    }

    pub(crate) async fn wait(&mut self) -> io::Result<ExitStatus> {
        drop(self.stdin.take());
        if let Some(status) = self.try_wait()? {
            return Ok(status);
        }

        let mut exit = ChildExit::observe(self.id().expect("unreaped child"));
        loop {
            exit.wait().await;
            if let Some(status) = self.try_wait()? {
                return Ok(status);
            }
        }
    }

    pub(crate) fn start_kill(&mut self) -> io::Result<()> {
        if self.try_wait()?.is_some() {
            return Ok(());
        }

        self.process.as_mut().expect("unreaped child").kill()
    }

    pub(crate) async fn kill(&mut self) -> io::Result<()> {
        self.start_kill()?;
        self.wait().await?;
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Drop for Child {
    fn drop(&mut self) {
        if self.kill_on_drop {
            let _ = self.start_kill();
        }
        // Close the SDK pipe ends before transferring responsibility for collecting the child.
        drop(self.stdin.take());
        drop(self.stdout.take());
        if let Some(process) = self.process.take() {
            child_reaper::released(process, self.runtime.take());
        }
    }
}
