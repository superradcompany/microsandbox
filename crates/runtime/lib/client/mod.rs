//! Contracts and host-side helpers used by clients that launch `msb`.

//--------------------------------------------------------------------------------------------------
// Exports
//--------------------------------------------------------------------------------------------------

pub mod boot_error;
pub(crate) mod bounded_state;
#[cfg(target_os = "linux")]
pub mod branch_grant;
#[cfg(target_os = "linux")]
pub mod broker_grants;
pub mod command_bindings;
pub mod compat;
pub mod control;
pub mod cpu;
#[cfg(windows)]
pub mod disk_lock_handoff;
pub mod execution_launch;
#[cfg(target_os = "linux")]
pub mod handle_recovery;
pub mod ipc;
#[cfg(target_os = "linux")]
mod jail_run;
pub mod jobs;
pub mod launch;
#[cfg(target_os = "linux")]
pub mod lifecycle_mapping;
pub mod log_collect;
pub mod log_spool;
pub mod logging;
pub mod maintenance;
#[cfg(target_os = "linux")]
pub mod memory_handoff;
#[cfg(unix)]
pub mod policy_journal;
#[cfg(target_os = "linux")]
pub mod prepared_launch;
#[cfg(all(target_os = "linux", feature = "net"))]
pub mod prepared_network;
#[cfg(target_os = "linux")]
pub mod resource_broker;
pub mod restored_exec_limits;
pub mod retention;
pub mod runtime_capability;
pub mod runtime_state;
pub mod startup_progress;
#[cfg(target_os = "linux")]
pub mod supervised_host;
#[cfg(target_os = "linux")]
pub mod supervised_storage;
#[cfg(windows)]
mod windows_log_mapping;
pub(crate) mod writeback;
pub mod writeback_recovery;
