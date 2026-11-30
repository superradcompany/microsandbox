//! Contracts and host-side helpers used by clients that launch `msb`.

//--------------------------------------------------------------------------------------------------
// Exports
//--------------------------------------------------------------------------------------------------

pub mod boot_error;
pub mod command_bindings;
pub mod compat;
pub mod control;
#[cfg(windows)]
pub mod disk_lock_handoff;
pub mod ipc;
pub mod jobs;
pub mod launch;
pub mod logging;
pub mod maintenance;
#[cfg(target_os = "linux")]
pub mod memory_handoff;
pub mod restored_exec_limits;
pub mod retention;
pub mod runtime_capability;
pub mod runtime_state;
pub mod startup_progress;
pub mod writeback_recovery;
