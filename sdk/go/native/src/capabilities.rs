//! Capability marker symbols the Go SDK probes by presence.
//!
//! Each marker is an exported symbol with no meaningful behavior: an older
//! native library lacks the symbol entirely, so the Go provider trampolines
//! treat `dlsym` failure as "unsupported" and refuse the option before
//! dispatch.

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Capability marker for published-port modification in the Go bindings.
#[unsafe(no_mangle)]
pub extern "C" fn msb_supports_port_modification() -> bool {
    true
}

/// Capability marker for secret policy modification in the Go bindings.
#[unsafe(no_mangle)]
pub extern "C" fn msb_supports_secret_policy_modification() -> bool {
    true
}

/// Capability marker for sandbox-wide placeholder passthrough in the Go bindings.
#[unsafe(no_mangle)]
pub extern "C" fn msb_supports_sandbox_secret_passthrough() -> bool {
    true
}

/// Capability marker for fixed stdin bytes in the Go bindings.
#[unsafe(no_mangle)]
pub extern "C" fn msb_supports_exec_stdin_bytes() -> bool {
    true
}

/// Capability marker for metrics sampling create options in the Go bindings.
#[unsafe(no_mangle)]
pub extern "C" fn msb_supports_metrics_sample_options() -> bool {
    true
}

/// Capability marker for attach resource limits in the Go bindings.
#[unsafe(no_mangle)]
pub extern "C" fn msb_supports_attach_rlimits() -> bool {
    true
}

/// Capability marker for per-exec resource limits in the Go bindings.
#[unsafe(no_mangle)]
pub extern "C" fn msb_supports_exec_rlimits() -> bool {
    true
}

/// Capability marker for sandbox-wide resource limits in the Go bindings.
#[unsafe(no_mangle)]
pub extern "C" fn msb_supports_sandbox_rlimits() -> bool {
    true
}

/// Capability marker for creating a sandbox without a network device in the Go bindings.
#[unsafe(no_mangle)]
pub extern "C" fn msb_supports_disable_network() -> bool {
    true
}

/// Capability marker for explicit event recording filters in the Go bindings.
#[unsafe(no_mangle)]
pub extern "C" fn msb_supports_event_recording_filters() -> bool {
    true
}

/// Capability marker for owned filesystem handles in the Go bindings.
#[unsafe(no_mangle)]
pub extern "C" fn msb_supports_fs_handles() -> bool {
    true
}

/// Capability marker for positional filesystem reads and writes in the Go
/// bindings.
#[unsafe(no_mangle)]
pub extern "C" fn msb_supports_fs_handle_io() -> bool {
    true
}

/// Capability marker for filesystem handle streams in the Go bindings.
#[unsafe(no_mangle)]
pub extern "C" fn msb_supports_fs_handle_streams() -> bool {
    true
}

/// Capability marker for directory handle reads in the Go bindings.
#[unsafe(no_mangle)]
pub extern "C" fn msb_supports_fs_handle_dir_reads() -> bool {
    true
}

/// Capability marker for path and handle metadata mutation in the Go bindings.
#[unsafe(no_mangle)]
pub extern "C" fn msb_supports_fs_set_stat() -> bool {
    true
}

/// Advertise enforcement of the snapshot import byte limit.
#[unsafe(no_mangle)]
pub extern "C" fn msb_supports_snapshot_import_budget() {}

/// Capability marker for local host secret-store administration in the Go bindings.
#[cfg(feature = "local")]
#[unsafe(no_mangle)]
pub extern "C" fn msb_supports_host_secret_store() -> bool {
    true
}
