//! Structured error mapping for portable bridge SDK wrappers.

use serde_json::json;

use crate::MicrosandboxError;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Map a [`MicrosandboxError`] into a stable machine-readable error code shared
/// across `/web`, Swift, Kotlin, and Dart SDKs.
pub fn bridge_error_code(error: &MicrosandboxError) -> &'static str {
    match error {
        MicrosandboxError::InvalidConfig(_) | MicrosandboxError::InvalidWorkdir { .. } => {
            "INVALID_CONFIG"
        }
        MicrosandboxError::NoDefaultCommand => "NO_DEFAULT_COMMAND",
        MicrosandboxError::SandboxNotFound(_) => "SANDBOX_NOT_FOUND",
        MicrosandboxError::SandboxAlreadyExists(_) => "SANDBOX_ALREADY_EXISTS",
        MicrosandboxError::SandboxNotRunning(_) => "SANDBOX_NOT_RUNNING",
        #[cfg(feature = "local")]
        MicrosandboxError::BootStart { .. } => "BOOT_START",
        MicrosandboxError::AgentClient(_) => "AGENT_CLIENT",
        MicrosandboxError::ExecTimeout(_) => "EXEC_TIMEOUT",
        MicrosandboxError::ExecFailed(_) => "EXEC_FAILED",
        MicrosandboxError::VolumeNotFound(_) => "VOLUME_NOT_FOUND",
        MicrosandboxError::VolumeAlreadyExists(_) => "VOLUME_ALREADY_EXISTS",
        #[cfg(feature = "net")]
        MicrosandboxError::NetworkBuilder(_) => "NETWORK_BUILDER",
        MicrosandboxError::PatchFailed(_) => "PATCH_FAILED",
        MicrosandboxError::SnapshotNotFound(_) => "SNAPSHOT_NOT_FOUND",
        MicrosandboxError::SnapshotAlreadyExists(_) => "SNAPSHOT_ALREADY_EXISTS",
        MicrosandboxError::Unsupported { .. } => "UNSUPPORTED",
        _ => "MICROSANDBOX_ERROR",
    }
}

/// Serialize a [`MicrosandboxError`] as a structured JSON payload `{ code, message }`.
pub fn bridge_error_json(error: &MicrosandboxError) -> String {
    json!({
        "code": bridge_error_code(error),
        "message": error.to_string(),
    })
    .to_string()
}
