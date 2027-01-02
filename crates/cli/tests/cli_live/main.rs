//! Consolidated live microVM CLI integration tests for `microsandbox-cli`.

mod copy_exclude;
mod exec_lifecycle;
mod exec_stdin;
mod exec_stream;
mod exec_stream_scenarios;
mod live_resize;
#[cfg(feature = "ssh")]
mod ssh;
mod wait;
