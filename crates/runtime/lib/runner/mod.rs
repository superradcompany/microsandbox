//! VM runner implementation linked into the `msb` process.

//--------------------------------------------------------------------------------------------------
// Exports
//--------------------------------------------------------------------------------------------------

pub(crate) mod agent_connection;
mod bootstrap;
#[cfg(windows)]
pub(crate) mod bootstrap_fs;
pub(crate) mod clock;
pub mod console;
pub(crate) mod control;
pub(crate) mod exec_control;
pub mod exec_log;
pub(crate) mod finished_ids;
pub mod heartbeat;
mod host;
pub(crate) mod jobs;
pub(crate) mod logging;
pub mod metrics;
pub(crate) mod metrics_memory;
mod placement;
pub mod policy;
#[cfg(all(unix, feature = "net"))]
mod policy_recording;
#[cfg(target_os = "linux")]
pub mod prepared;
pub(crate) mod progress;
pub mod relay;
#[cfg(all(test, target_os = "linux"))]
mod reservation_tests;
mod services;
pub(crate) mod startup;
pub(crate) mod storage_observation;
pub mod vm;
pub(crate) mod workload_control;
