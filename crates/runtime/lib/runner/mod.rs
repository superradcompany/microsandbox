//! VM runner implementation linked into the `msb` process.

//--------------------------------------------------------------------------------------------------
// Exports
//--------------------------------------------------------------------------------------------------

#[cfg(windows)]
pub(crate) mod bootstrap_fs;
pub(crate) mod clock;
pub mod console;
pub(crate) mod control;
pub mod cpu;
#[cfg(windows)]
pub(crate) mod elevation;
pub(crate) mod exec_control;
pub mod exec_log;
pub(crate) mod finished_ids;
pub mod heartbeat;
pub(crate) mod jobs;
pub(crate) mod logging;
pub mod metrics;
pub(crate) mod metrics_memory;
pub mod policy;
#[cfg(all(unix, feature = "net"))]
mod policy_recording;
pub(crate) mod progress;
pub mod relay;
pub(crate) mod startup;
pub(crate) mod storage_observation;
pub mod vm;
pub(crate) mod workload_control;
pub(crate) mod writeback;
