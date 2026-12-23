// napi's `#[napi]` macro generates registration code that references
// each exported function in the cdylib build, keeping them live. The
// test compile target omits that registration, so those functions look
// unused under `cargo test` / `cargo check --tests`. Silence dead_code
// in test builds only — production builds still lint it normally.
#![cfg_attr(test, allow(dead_code))]

mod agent;
mod attach_options_builder;
mod context;
mod dns_builder;
mod error;
mod exec;
mod exec_options_builder;
mod fs;
mod http_builder;
mod image;
mod image_builder;
mod init_options_builder;
mod interface_overrides_builder;
mod jobs;
mod lifecycle;
mod metrics;
mod mount_builder;
mod network_builder;
mod network_policy_builder;
mod numeric;
mod outbound_proxy_builder;
mod patch_builder;
mod path;
mod provider;
mod pull_progress;
mod rate_limiter_builder;
mod registry_builder;
mod resize;
mod restore_builder;
mod root_disk_builder;
mod runtime_config;
mod sandbox;
mod sandbox_builder;
mod secret_builder;
mod service;
mod setup;
mod shared_handle;
mod snapshot;
mod snapshot_builder;
mod snapshot_copy_builder;
mod snapshot_group;
mod ssh;
mod storage;
mod tls_builder;
mod types;
mod volume;
mod volume_builder;
