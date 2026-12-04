//! Cloud snapshot request, resource, and operation wire contracts.

use std::collections::BTreeMap;
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::CloudErrorDetails;
use crate::snapshot::cloud_manifest::Manifest as SnapshotManifest;

//--------------------------------------------------------------------------------------------------
// Types: Snapshots
//--------------------------------------------------------------------------------------------------

/// Kind of cloud snapshot artifact or capture operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum CloudSnapshotKind {
    /// Capture disk state only.
    Disk,
}

/// Settings shared by every cloud snapshot capture kind.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct CloudSnapshotSpec {
    /// Immutable identifier of the sandbox to capture.
    pub sandbox_id: String,
    /// Snapshot name.
    pub name: String,
    /// Directory on a mounted host volume to write the artifact into. `None`
    /// stores the snapshot in managed snapshot storage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "ts", ts(type = "string | null"))]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub dest_dir: Option<PathBuf>,
    /// User-defined labels stored on the snapshot.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    /// Replace an existing snapshot with the same name.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub force: bool,
    /// Record payload integrity metadata during capture.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub record_integrity: bool,
}

/// Wire shape of a cloud snapshot create request body.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CloudCreateSnapshotRequest {
    /// Capture disk state only.
    Disk {
        /// Settings shared by every snapshot kind.
        #[serde(flatten)]
        snapshot: CloudSnapshotSpec,
    },
}

/// Fields shared by every completed cloud snapshot kind.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct CloudSnapshotDetails {
    /// Snapshot name.
    pub name: String,
    /// Where the snapshot artifact resides.
    pub location: CloudSnapshotLocation,
    /// Identifier of the sandbox the snapshot was captured from, when known.
    #[serde(default)]
    pub sandbox_id: Option<String>,
    /// Snapshot group name when this checkpoint belongs to a named group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Parent checkpoint digest when recorded in a snapshot group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_digest: Option<String>,
    /// Snapshot identity: the `sha256:` digest of the canonical descriptor.
    pub digest: String,
    /// Stored payload size in bytes.
    pub size_bytes: u64,
    /// Canonical snapshot descriptor.
    pub manifest: SnapshotManifest,
    /// User-defined labels stored on the snapshot.
    pub labels: BTreeMap<String, String>,
    /// Creation timestamp.
    #[cfg_attr(feature = "ts", ts(type = "string"))]
    pub created_at: DateTime<Utc>,
}

/// Wire shape of a completed cloud snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CloudSnapshot {
    /// A disk-only snapshot.
    Disk {
        /// Fields shared by every snapshot kind.
        #[serde(flatten)]
        snapshot: CloudSnapshotDetails,
    },
}

/// Public locator for a managed or host-volume cloud snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CloudSnapshotLocation {
    /// Held in managed snapshot storage.
    Managed {
        /// Identifier of the stored artifact.
        id: String,
    },
    /// Stored in a directory on a mounted host volume.
    HostVolume {
        /// Artifact directory path on the host volume.
        path: String,
    },
}

/// Wire shape of the asynchronous snapshot operation returned by snapshot
/// capture endpoints.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct CloudSnapshotOperation {
    /// Server-side operation identifier.
    pub id: String,
    /// Kind of snapshot being captured.
    pub kind: CloudSnapshotKind,
    /// Current operation status.
    pub status: CloudSnapshotOperationStatus,
    /// The resulting snapshot, present once the operation succeeds.
    #[serde(default)]
    pub result: Option<CloudSnapshot>,
    /// Group head outcome committed by this operation, when targeting a snapshot group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_update: Option<CloudHeadUpdate>,
    /// Error details for a failed operation.
    #[serde(default)]
    pub error: Option<CloudErrorDetails>,
    /// Creation timestamp.
    #[cfg_attr(feature = "ts", ts(type = "string"))]
    pub created_at: DateTime<Utc>,
    /// Timestamp of the most recent status change.
    #[cfg_attr(feature = "ts", ts(type = "string"))]
    pub updated_at: DateTime<Utc>,
    /// Timestamp of the terminal status, when the operation has finished.
    #[serde(default)]
    #[cfg_attr(feature = "ts", ts(type = "string | null"))]
    pub completed_at: Option<DateTime<Utc>>,
}

/// Status of an asynchronous cloud snapshot operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum CloudSnapshotOperationStatus {
    /// Accepted but not yet started.
    Queued,
    /// The operation is running.
    InProgress,
    /// The snapshot is complete and available.
    Succeeded,
    /// The operation failed.
    Failed,
}

//--------------------------------------------------------------------------------------------------
// Types: Snapshot Groups
//--------------------------------------------------------------------------------------------------

/// Availability of a snapshot group's bound source sandbox at inspection time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum CloudSnapshotSourceStatus {
    /// The recorded source sandbox still exists in the organization.
    Available,
    /// The recorded source sandbox was deleted.
    MissingSandbox,
}

/// Source sandbox association recorded for a cloud snapshot group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct CloudSnapshotSourceBinding {
    /// Immutable cloud sandbox identifier bound to this group, or `None` when the sandbox was deleted.
    #[serde(default)]
    pub sandbox_id: Option<String>,
    /// Sandbox name recorded when the group was created.
    pub recorded_name: String,
    /// Current name of the bound sandbox, when it still exists.
    #[serde(default)]
    pub current_name: Option<String>,
    /// Availability of the bound source sandbox at inspection time.
    pub status: CloudSnapshotSourceStatus,
}

/// Why a cloud snapshot group's selected head changed or stayed the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum CloudHeadUpdateReason {
    /// Initial capture populated an empty group.
    Initialized,
    /// A new checkpoint advanced the selected head.
    FastForwarded,
    /// A caller explicitly selected an existing member.
    Selected,
    /// The requested head was already selected.
    Unchanged,
    /// The capture did not fast-forward the current head.
    Diverged,
    /// Head selection was explicitly cleared or no parent remained after deletion.
    Cleared,
    /// Deleting the selected head moved selection to its surviving same-group parent.
    ParentSelected,
}

/// Outcome of a group head mutation or capture operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct CloudHeadUpdate {
    /// Snapshot group name.
    pub group: String,
    /// Previously selected stable checkpoint ID (`snap_...`), if any.
    #[serde(default)]
    pub previous: Option<String>,
    /// Selected stable checkpoint ID (`snap_...`) after the operation, if any.
    #[serde(default)]
    pub head: Option<String>,
    /// Reason the head changed or stayed unchanged.
    pub reason: CloudHeadUpdateReason,
    /// Whether the selected head changed.
    pub changed: bool,
}

/// Summary of a cloud snapshot group returned by list endpoints.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct CloudSnapshotGroupSummary {
    /// Server-side snapshot group identifier.
    pub id: String,
    /// Organization-unique group name.
    pub name: String,
    /// Selected head's stable checkpoint ID (`snap_...`), or `None` when headless.
    #[serde(default)]
    pub head: Option<String>,
    /// Selected head's group-local checkpoint name, or `None` when headless.
    #[serde(default)]
    pub head_name: Option<String>,
    /// Server-side UUID of the selected head snapshot, or `None` when headless.
    #[serde(default)]
    pub head_snapshot_id: Option<String>,
    /// Number of retained checkpoints in this group.
    pub checkpoint_count: u64,
    /// Bound source sandbox metadata, when recorded.
    #[serde(default)]
    pub source: Option<CloudSnapshotSourceBinding>,
    /// Creation timestamp.
    #[cfg_attr(feature = "ts", ts(type = "string"))]
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp.
    #[cfg_attr(feature = "ts", ts(type = "string"))]
    pub updated_at: DateTime<Utc>,
}

/// Detailed metadata returned by group inspection endpoints.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct CloudSnapshotGroupInfo {
    /// Server-side snapshot group identifier.
    pub id: String,
    /// Organization-unique group name.
    pub name: String,
    /// Selected head's stable checkpoint ID (`snap_...`), or `None` when headless.
    #[serde(default)]
    pub head: Option<String>,
    /// Selected head's group-local checkpoint name, or `None` when headless.
    #[serde(default)]
    pub head_name: Option<String>,
    /// Server-side UUID of the selected head snapshot, or `None` when headless.
    #[serde(default)]
    pub head_snapshot_id: Option<String>,
    /// Number of retained checkpoints in this group.
    pub checkpoint_count: u64,
    /// Bound source sandbox metadata, when recorded.
    #[serde(default)]
    pub source: Option<CloudSnapshotSourceBinding>,
    /// Creation timestamp.
    #[cfg_attr(feature = "ts", ts(type = "string"))]
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp.
    #[cfg_attr(feature = "ts", ts(type = "string"))]
    pub updated_at: DateTime<Utc>,
}

/// Request body to create a new cloud snapshot group with its initial checkpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct CloudCreateSnapshotGroupRequest {
    /// Organization-unique name for the new snapshot group.
    pub name: String,
    /// Immutable identifier of the sandbox bound to this group.
    pub sandbox_id: String,
    /// Optional group-local name for the initial checkpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_name: Option<String>,
    /// User-defined labels stored on the initial checkpoint.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    /// Record payload integrity metadata during capture.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub record_integrity: bool,
}

/// Request body to append a checkpoint to an existing cloud snapshot group.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct CloudAppendGroupCheckpointRequest {
    /// Optional expected source sandbox identifier; must match the group's binding if provided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_id: Option<String>,
    /// Optional group-local name for the new checkpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_name: Option<String>,
    /// User-defined labels stored on the new checkpoint.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    /// Record payload integrity metadata during capture.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub record_integrity: bool,
}

/// Request body to select or clear a cloud snapshot group's head.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct CloudSetGroupHeadRequest {
    /// Group member selector (name, UUID, or `snap_...`), or `None` to clear head selection.
    #[serde(default)]
    pub member: Option<String>,
}

/// Response body returned when removing an entire cloud snapshot group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct CloudSnapshotGroupRemoveResult {
    /// Removed group's name.
    pub group: String,
    /// Stable checkpoint IDs (`snap_...`) removed with the group.
    pub removed: Vec<String>,
    /// Head outcome recorded by this removal.
    pub head_update: CloudHeadUpdate,
    /// Non-fatal cleanup notes, if any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Response body returned when removing one checkpoint from a cloud snapshot group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct CloudCheckpointRemoveResult {
    /// Stable checkpoint ID (`snap_...`) removed by this operation.
    pub id: String,
    /// Group head decision committed atomically with removal.
    #[serde(default)]
    pub head_update: Option<CloudHeadUpdate>,
    /// Non-fatal cleanup notes, if any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl CloudCreateSnapshotRequest {
    /// Return the requested snapshot kind.
    pub const fn kind(&self) -> CloudSnapshotKind {
        match self {
            Self::Disk { .. } => CloudSnapshotKind::Disk,
        }
    }

    /// Return settings shared by every snapshot kind.
    pub const fn snapshot_spec(&self) -> &CloudSnapshotSpec {
        match self {
            Self::Disk { snapshot } => snapshot,
        }
    }

    /// Return mutable settings shared by every snapshot kind.
    pub const fn snapshot_spec_mut(&mut self) -> &mut CloudSnapshotSpec {
        match self {
            Self::Disk { snapshot } => snapshot,
        }
    }
}

impl CloudSnapshot {
    /// Return the completed snapshot kind.
    pub const fn kind(&self) -> CloudSnapshotKind {
        match self {
            Self::Disk { .. } => CloudSnapshotKind::Disk,
        }
    }

    /// Return fields shared by every snapshot kind.
    pub const fn details(&self) -> &CloudSnapshotDetails {
        match self {
            Self::Disk { snapshot } => snapshot,
        }
    }

    /// Consume this snapshot and return its shared fields.
    pub fn into_details(self) -> CloudSnapshotDetails {
        match self {
            Self::Disk { snapshot } => snapshot,
        }
    }
}
