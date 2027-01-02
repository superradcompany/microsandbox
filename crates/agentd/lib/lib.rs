//! `microsandbox-agentd` is the PID 1 init process and agent daemon
//! that runs inside the microVM guest.
//!
//! This crate is Linux-only.

#![cfg(target_os = "linux")]
#![warn(missing_docs)]

mod config;
mod error;
mod exec_output;
mod mount_checkpoint;
mod network_reset;
mod resources;
mod rlimit;
mod root_disk;
#[cfg(test)]
mod test_support;
mod workload;

//--------------------------------------------------------------------------------------------------
// Exports
//--------------------------------------------------------------------------------------------------

pub mod agent;
pub mod clock;
pub mod fs;
pub mod handoff;
pub mod heartbeat;
pub mod init;
pub mod network;
pub mod process;
pub mod serial;
pub mod session;
pub mod snapshot_patch;
pub mod storage_preview;
pub mod tcp;
pub mod teardown;
pub mod tls;

pub use config::{AgentdConfig, BootParams, HandoffInit, SecurityProfile};
pub use error::*;
