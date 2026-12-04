//! Supervisor capture inputs, independent of the portable snapshot artifact format.

use serde::{Deserialize, Serialize};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Capture and publication choices. The source comes exclusively from the intent's locator.
///
/// Keeping the source out of this record prevents a request from reserving one sandbox while
/// asking the snapshot backend to capture a different one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotCaptureOptions {
    /// Guest writeback policy before capture.
    pub guest_flush: microsandbox_types::GuestFlush,
    /// Friendly snapshot name; empty selects a generated name.
    pub name: String,
    /// Optional snapshot group.
    pub group: Option<String>,
    /// Caller-resolved absolute snapshot store directory, when overridden.
    pub dest_dir: Option<String>,
    /// User labels, preserving the submitted order and duplicate-key handling.
    pub labels: Vec<(String, String)>,
    /// Allow replacement of an archive destination, not an installed snapshot member.
    pub force: bool,
    /// Record content integrity while capturing disks.
    pub record_integrity: bool,
    /// Capture execution and memory as well as disks.
    pub full: bool,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SnapshotCaptureOptions {
    /// Validate host path syntax without touching storage or reserving a sandbox.
    pub fn validate(&self) -> bool {
        self.dest_dir
            .as_ref()
            .is_none_or(|path| !path.contains('\0') && std::path::Path::new(path).is_absolute())
    }
}
