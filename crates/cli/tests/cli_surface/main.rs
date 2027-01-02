//! Consolidated non-VM CLI surface tests for `microsandbox-cli`.

mod context;
mod exec_cloud;
#[cfg(unix)]
mod image_load_interrupt;
mod image_prune_exclude_from;
mod jobs_surface;
#[cfg(feature = "net")]
mod modify_secret_output;
mod runtime_version;
mod service_surface;
mod snapshot_surface;
mod stop_cloud;
