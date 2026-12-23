//! Host terminal integration shared by interactive sandbox sessions.

#[cfg(any(windows, test))]
mod encoding;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

#[cfg(unix)]
pub(crate) use unix::TerminalResize;
#[cfg(windows)]
pub(crate) use windows::{
    WindowsTerminalEvent, WindowsTerminalEventPump, WindowsTerminalGuard, current_terminal_size,
};
