//! Consolidated live local microVM integration tests for `microsandbox`.

#[cfg(unix)]
mod attach_output;
mod bulk_limits;
mod child_reaping;
mod create_from_spec;
#[cfg(feature = "local")]
mod creation_progress_live;
#[cfg(all(target_os = "linux", feature = "local"))]
mod detached_reaping;
#[cfg(feature = "net")]
mod dns_matrix;
#[cfg(feature = "net")]
mod domain_policy;
#[cfg(feature = "local")]
mod eager_lifecycle_live;
#[cfg(feature = "local")]
mod exec_limits;
mod exec_limits_live;
mod flat_rootfs_e2e;
#[cfg(all(unix, feature = "local", feature = "net"))]
mod guest_firewall;
#[cfg(feature = "net")]
mod host_access;
#[cfg(feature = "net")]
mod http_connect_secret;
#[cfg(feature = "net")]
mod http_deny;
mod init_handoff;
mod jobs;
#[cfg(feature = "local")]
mod log_registry_e2e;
mod log_stream_e2e;
mod long_sandbox_name;
#[cfg(feature = "net")]
mod network_ports;
#[cfg(all(feature = "local", any(unix, windows)))]
mod oci_upper_lock_live;
#[cfg(feature = "net")]
mod outbound_proxy;
mod parent_watchdog;
#[cfg(feature = "net")]
mod plain_http_secret;
#[cfg(feature = "local")]
mod portable_defaults_live;
mod readonly_file_mount;
mod replace;
#[cfg(all(unix, feature = "local"))]
mod resource_exhaustion;
mod retained_helpers_live;
#[cfg(all(feature = "local", any(target_os = "linux", target_os = "macos")))]
mod runtime_signals;
#[cfg(feature = "net")]
mod secret_header_fields;
mod security_profile;
#[cfg(feature = "local")]
mod snapshot_path_launch_live;
#[cfg(feature = "ssh")]
mod ssh;
mod stdin;
mod stop_flush;
#[cfg(feature = "net")]
mod tls;
#[cfg(feature = "net")]
mod tls_intercept;
