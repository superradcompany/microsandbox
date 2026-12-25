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

/// Capability marker for HTTP CONNECT proxy `User-Agent` headers in the Go bindings.
#[unsafe(no_mangle)]
pub extern "C" fn msb_supports_http_connect_user_agent() -> bool {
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

/// Capability marker for explicit event recording filters in the Go bindings.
#[unsafe(no_mangle)]
pub extern "C" fn msb_supports_event_recording_filters() -> bool {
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
