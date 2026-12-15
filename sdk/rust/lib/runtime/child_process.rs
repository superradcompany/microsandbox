//! Spawn SDK-owned processes without changing the Unix host's signal handlers.

use std::io;

#[cfg(not(unix))]
pub(crate) use tokio::process::Child;
use tokio::process::Command;
#[cfg(unix)]
pub(crate) use unix::Child;

#[cfg(unix)]
mod unix;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Spawn a child that can outlive its SDK handle.
pub(crate) fn spawn(command: &mut Command) -> io::Result<Child> {
    #[cfg(unix)]
    return Child::spawn(command.as_std_mut(), false);
    #[cfg(not(unix))]
    command.spawn()
}

/// Spawn a helper that should be terminated if its caller drops it.
pub(crate) fn spawn_kill_on_drop(command: &mut Command) -> io::Result<Child> {
    #[cfg(unix)]
    return Child::spawn(command.as_std_mut(), true);
    #[cfg(not(unix))]
    command.kill_on_drop(true).spawn()
}
