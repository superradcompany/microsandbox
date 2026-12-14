//! Owned requests and results crossing the UI/runtime boundary.

use crate::domain::{Network, Sandbox, VolumeSummary};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Validated creation draft, independent of mutable UI selection.
#[derive(Clone, Debug)]
pub(crate) struct Creation {
    /// Unique sandbox name.
    pub name: String,
    /// OCI image reference.
    pub image: String,
    /// Virtual CPU allocation.
    pub cpus: u8,
    /// Memory allocation in MiB.
    pub memory: u32,
    /// Outbound access policy.
    pub network: Network,
    /// Exact allowed hostnames.
    pub domains: Vec<String>,
}

/// One operation against an explicitly selected local catalog.
#[derive(Clone, Debug)]
pub(crate) enum Command {
    /// Download an OCI image into the desktop catalog.
    PullImage(String),
    /// Remove an unused image without force.
    RemoveImage(String),
    /// Create reusable directory storage in the local catalog.
    CreateVolume(String),
    /// Reload persisted sandbox state.
    Refresh,
    /// Capture a full, resumable checkpoint.
    Snapshot(String, String),
    /// Restore a durable checkpoint into a new sandbox.
    Restore(String, String),
    /// Fork a live sandbox into an independent child.
    Fork(String, String),
    /// Create a detached VM.
    Create(Creation),
    /// Suspend a running VM.
    Pause(String),
    /// Start or resume a VM.
    Start(String),
    /// Stop a VM while preserving storage.
    Stop(String),
    /// Run a bounded, non-interactive guest shell command.
    Exec(String, String),
    /// List files in the guest workspace.
    Files(String),
    /// Read one guest text file on demand.
    Read(String, String),
    /// Write one guest text file; the boolean requires a new file.
    Write(String, String, String, bool),
}

/// Completed operation and refreshed authoritative state.
#[derive(Clone, Debug)]
pub(crate) struct Outcome {
    /// Persisted sandbox catalog after the operation.
    pub boxes: Vec<Sandbox>,
    /// Cached OCI images reported by the runtime.
    pub images: Vec<(String, String, String)>,
    /// Reusable volumes reported by the runtime.
    pub volumes: Vec<VolumeSummary>,
    /// Newly created sandbox to select, when applicable.
    pub selected: Option<String>,
    /// Updated workspace listing for a sandbox.
    pub files: Option<(String, Vec<(String, String)>)>,
    /// Loaded editor contents, keyed by sandbox and filename.
    pub text: Option<(String, String, String)>,
    /// Command result, keyed by sandbox name.
    pub output: Option<(String, String)>,
    /// Successful session action, keyed by sandbox name.
    pub activity: Option<(String, String)>,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Validate a portable snapshot alias before the runtime performs an expensive capture.
pub(crate) fn valid_checkpoint_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && matches!(stem.as_bytes()[3], b'1'..=b'9'));
    !reserved
        && name.len() <= 128
        && !name.ends_with('.')
        && name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}
