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

/// Group admission mode for a supervised snapshot capture.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotCaptureMode {
    /// Legacy create-or-append semantics (`SnapshotOps::create`).
    #[default]
    Legacy,
    /// Create a brand-new named snapshot group, rejecting existing groups (`SnapshotOps::create_group`).
    NewGroup,
    /// Append a checkpoint to an already-existing group, rejecting missing groups (`SnapshotOps::checkpoint`).
    ExistingGroup,
}

/// Head outcome reported by a supervised snapshot capture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotHeadUpdate {
    /// Local snapshot group name.
    pub group: String,
    /// Previously selected stable snapshot ID, when the group had a head.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<String>,
    /// Stable snapshot ID selected after capture, or none for a cleared head.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<String>,
    /// Explanation for advancing or retaining the selected head.
    pub reason: SnapshotHeadUpdateReason,
    /// Whether the selected head changed.
    pub changed: bool,
}

/// Reason a supervised snapshot capture advanced or retained the group head.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotHeadUpdateReason {
    /// The first candidate initialized an empty group.
    Initialized,
    /// The candidate is a proven descendant of the current head.
    FastForwarded,
    /// The caller explicitly selected an installed member.
    Selected,
    /// The candidate was already selected, or the caller only read the head.
    Unchanged,
    /// The candidate is not a descendant of the current head.
    Diverged,
    /// Missing history prevents proving that the candidate descends from the head.
    UnknownAncestry,
    /// Supplied archive heads have multiple tips that known ancestry cannot order.
    AmbiguousCandidates,
    /// The caller explicitly cleared the selected head.
    Cleared,
    /// Removing the head selected its surviving recorded same-group parent.
    ParentSelected,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SnapshotCaptureMode {
    /// Return true for the default legacy mode so wire serialization stays unchanged for older peers.
    #[allow(clippy::trivially_copy_pass_by_ref)]
    pub fn is_legacy(&self) -> bool {
        matches!(self, Self::Legacy)
    }
}

impl SnapshotCaptureOptions {
    /// Validate host path syntax without touching storage or reserving a sandbox.
    pub fn validate(&self) -> bool {
        self.dest_dir
            .as_ref()
            .is_none_or(|path| !path.contains('\0') && std::path::Path::new(path).is_absolute())
    }
}
