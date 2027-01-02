//! Local backend: Snapshot save / load via `.msb` bundles (tar + zstd, or explicit plain tar).
//! Encoding is detected from contents; legacy suffixes and extensionless inputs remain valid.
//!
//! Default archive format is zstd-compressed tar. Regular files with holes, notably the sparse `upper.ext4` whose logical size is the configured upper cap rather than the data
//! written, are stored as old-GNU sparse entries (type `S`): only allocated extents are read and archived, so save cost scales with the data a sandbox actually wrote instead of
//! the upper layer's logical size. Dense files keep plain regular entries. Plain `.tar` archives are also accepted on load.
//!
//! Load walks the tar records itself rather than going through `tokio_tar::Archive`: the entry grammar is closed (regular files, directories, and old-GNU sparse entries at fixed
//! depths, produced by our own save path), and owning the walk lets sparse entries be restored map-driven: data runs copied straight off the wire, holes never written and kept
//! unallocated per platform ([`extent::mark_sparse`] on NTFS, [`extent::punch_hole_aligned`] on APFS). `tokio_tar` remains the header codec and the dense-entry writer.

mod batch;
mod budget;
mod delta;
mod encryption;
mod extensions;
mod inspect;
pub(super) mod launch;
mod owned;
#[cfg(test)]
mod writer_tests;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
#[cfg(windows)]
use std::iter;
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Instant;

use async_compression::tokio::bufread::ZstdDecoder;
use async_compression::tokio::write::ZstdEncoder;
use microsandbox_image::checkpoint::{CheckpointClosure, MemoryExtentContent, ObjectId};
use microsandbox_image::snapshot::migration::V066_DESCRIPTOR_FILENAME;
use microsandbox_image::snapshot::{
    DEFAULT_UPPER_FILE, DESCRIPTOR_FILENAME, MAX_JSON_SAFE_INTEGER, Manifest, SnapshotState,
    UpperIntegrity,
};
use microsandbox_runtime::launch::RootfsUpperLayerConfig;
use microsandbox_types::snapshot::GUEST_CLOCK_EXTENSION;
use microsandbox_utils::extent::{self, ExtentMap};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader, ReadBuf};
use tokio_tar::{Builder, EntryType, Header, HeaderMode};
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
};

use crate::context::LocalContext;
use crate::context::local::creation::CreationStorage;
use crate::{MicrosandboxError, MicrosandboxResult, Operation, UnsupportedReason};

pub use crate::snapshot::{LoadOpts, SaveOpts};

use self::budget::ImportBudget;

use super::{
    CHECKPOINT_DIRECTORY, Snapshot, SnapshotHandle, store, validate_checkpoint_owned_inventory,
};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const MAX_INVENTORY_BYTES: u64 = 4 * 1024 * 1024;
const ARCHIVE_MEMBER_TRANSPORT_ALGORITHM: &str = "msb-archive-member-blake3-v1";
const ARCHIVE_MEMBER_TRANSPORT_DOMAIN: &[u8] = b"msb-archive-member-blake3-v1\0";
const TAR_BLOCK: u64 = 512;

// Sparse-map slots inline in a GNU header / per extended sparse block.
const GNU_HEADER_SPARSE_SLOTS: usize = 4;
const GNU_EXT_SPARSE_SLOTS: usize = 21;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

struct PendingVmdkRepair {
    cache: microsandbox_image::GlobalCache,
    manifest: microsandbox_image::Digest,
    layers: Vec<microsandbox_image::Digest>,
}

struct StagedCacheInstall {
    stage: PathBuf,
    reference: microsandbox_image::Reference,
    metadata: Vec<u8>,
    files: HashSet<PathBuf>,
    vmdk: Option<PendingVmdkRepair>,
}

/// Operation-owned import facts; legacy callers still receive their archive-head handles.
pub(super) struct ImportedBatch {
    pub(super) operation_id: String,
    pub(super) group_path: PathBuf,
    pub(super) heads: Vec<SnapshotHandle>,
    pub(super) members: Vec<SnapshotHandle>,
    pub(super) added: Vec<crate::snapshot::SnapshotId>,
    pub(super) reused: Vec<crate::snapshot::SnapshotId>,
    pub(super) head_update: crate::HeadUpdate,
    pub(super) warnings: Vec<String>,
}

struct UnpackedArchive {
    manifest_dirs: Vec<PathBuf>,
    head: Option<String>,
    inventory: Option<ArchiveInventory>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ArchiveInventory {
    schema: String,
    head: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    suggested_name: Option<String>,
    completeness: String,
    members: Vec<ArchiveSnapshot>,
    entries: Vec<ArchiveEntry>,
    limits: ArchiveLimits,
    extensions: BTreeMap<String, serde_json::Value>,
    requires: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ArchiveSnapshot {
    snapshot_id: String,
    descriptor_path: String,
    descriptor_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ArchiveLimits {
    entry_count: u64,
    encoded_bytes: u64,
    apparent_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ArchiveEntry {
    path: String,
    owner_snapshot: Option<String>,
    kind: String,
    included: bool,
    encoded_size: u64,
    apparent_size: u64,
    sparse_ranges: Vec<[u64; 2]>,
    #[serde(deserialize_with = "deserialize_required_option")]
    integrity: Option<UpperIntegrity>,
    /// Package-bound integrity computed while this member's stored bytes flow.
    /// Released inventory archives omit this field and remain readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    transport_integrity: Option<ArchiveTransportIntegrity>,
}

/// Inventory emitted by the released v0.6.7-v0.6.16 archive writer.
///
/// It remains a private decoder: successful imports are normalized to the
/// current descriptor and index model instead of preserving this shape.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleasedArchiveInventory {
    schema: u32,
    artifact: String,
    head: String,
    suggested_name: Option<String>,
    completeness: String,
    with_parents: bool,
    with_image: bool,
    snapshots: Vec<ReleasedArchiveSnapshot>,
    entries: Vec<ReleasedArchiveEntry>,
    protection_requirements: Vec<serde_json::Value>,
    extensions: BTreeMap<String, serde_json::Value>,
    requires: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleasedArchiveSnapshot {
    snapshot_id: String,
    descriptor: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleasedArchiveEntry {
    path: String,
    owner_snapshot: Option<String>,
    kind: String,
    included: bool,
    encoded_size: u64,
    apparent_size: u64,
    #[serde(deserialize_with = "deserialize_required_option")]
    integrity: Option<UpperIntegrity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    transport_integrity: Option<ArchiveTransportIntegrity>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ArchiveTransportIntegrity {
    algorithm: String,
    digest: String,
}

struct ObservedArchiveEntry {
    encoded_size: u64,
    apparent_size: u64,
    sparse_ranges: Vec<[u64; 2]>,
    transport_integrity: ArchiveTransportIntegrity,
}

struct WrittenArchiveMember {
    encoded_size: u64,
    apparent_size: u64,
    transport_integrity: ArchiveTransportIntegrity,
    sparse_ranges: Vec<[u64; 2]>,
}

#[derive(Clone)]
struct CheckpointArchiveMember {
    source: PathBuf,
    archive_path: String,
    kind: &'static str,
    apparent_size: u64,
}

/// Child construction state streamed from one archive without installing a snapshot artifact.
pub(crate) struct ArchiveChildMaterialization {
    pub(crate) cache_operation: microsandbox_image::GlobalCache,
    /// Whether the archive itself bundled and installed OCI image cache files.
    pub(crate) bundled_image: bool,
    pub(crate) manifest: microsandbox_image::snapshot::Manifest,
    pub(crate) checkpoint_restore: Option<microsandbox_runtime::launch::CheckpointRestoreConfig>,
    pub(crate) upper_layers: Vec<microsandbox_runtime::launch::RootfsUpperLayerConfig>,
    pub(crate) disk_mounts: Vec<microsandbox_types::VolumeMount>,
    /// Guest paths of captured external binds that a disk-only restore of a checkpoint needs
    /// destination mounts for.
    pub(crate) required_bind_paths: Vec<String>,
}

/// Updates a member transport hash as the archive writer consumes the source.
struct TransportHashingReader<R> {
    inner: R,
    hasher: blake3::Hasher,
    bytes_read: u64,
}

/// Allocation map of a sparse file, in tar-block granularity.
struct SparseMap {
    /// Logical (apparent) file size.
    len: u64,
    /// Sum of segment lengths = the tar header `size` field.
    archived: u64,
    /// Sorted `(offset, length)` data segments, 512-aligned except the
    /// final one, which may end at an unaligned `len`.
    segments: Vec<(u64, u64)>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl PendingVmdkRepair {
    async fn finish(self) -> MicrosandboxResult<()> {
        self.cache
            .rewrite_vmdk_async(&self.manifest, &self.layers)
            .await?;
        Ok(())
    }
}

impl StagedCacheInstall {
    async fn install_backing(
        self,
        cache_dir: &Path,
    ) -> MicrosandboxResult<Option<PendingVmdkRepair>> {
        for source in &self.files {
            install_cache_file(source, &self.stage, cache_dir).await?;
        }
        if let Some(vmdk) = self.vmdk {
            vmdk.cache
                .install_vmdk_if_missing_async(&vmdk.manifest, &vmdk.layers)
                .await?;
            if !vmdk
                .cache
                .is_vmdk_complete_for_layers(&vmdk.manifest, &vmdk.layers)
            {
                // Replacing an existing descriptor must wait until the import is accepted.
                return Ok(Some(vmdk));
            }
        }
        Ok(None)
    }
}

impl LocalContext {
    /// Admit restore-only boot policy at the existing descriptor parse point, before
    /// materializing checkpoint resources or publishing the child.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn materialize_archive_for_child(
        &self,
        archive: &Path,
        child_stage: &CreationStorage,
        disk_only: bool,
        base: Option<&str>,
        choices: &crate::sandbox::restore_resources::RestoreResources,
        caller_overrides: Option<&crate::SandboxConfigPatch>,
        image_cache_dir: Option<&Path>,
    ) -> MicrosandboxResult<ArchiveChildMaterialization> {
        let total_started = Instant::now();
        tokio::fs::create_dir_all(child_stage).await?;

        let cache_dir = self.resolve_image_cache_dir(image_cache_dir)?;
        let cache_tmp_dir = cache_dir.join("tmp");
        tokio::fs::create_dir_all(&cache_tmp_dir).await?;

        let cache_stage = tempfile::Builder::new()
            .prefix("snapshot-child-import-")
            .tempdir_in(&cache_tmp_dir)?;

        let file = tokio::fs::File::open(archive).await.map_err(|error| {
            MicrosandboxError::SnapshotIntegrity(format!(
                "cannot open snapshot archive {}: {error}",
                archive.display()
            ))
        })?;
        let mut buffered = BufReader::with_capacity(1024 * 1024, file);
        let is_zstd = buffered
            .fill_buf()
            .await?
            .starts_with(&[0x28, 0xb5, 0x2f, 0xfd]);

        // Direct restore has no import-size option.
        let mut budget = ImportBudget::unlimited();
        let unpack_started = Instant::now();
        let unpacked = if is_zstd {
            Box::pin(unpack_archive(
                ZstdDecoder::new(buffered),
                child_stage,
                cache_stage.path(),
                &mut budget,
            ))
            .await?
        } else {
            Box::pin(unpack_archive(
                buffered,
                child_stage,
                cache_stage.path(),
                &mut budget,
            ))
            .await?
        };

        let unpack_us = unpack_started.elapsed().as_micros();
        let archive_bytes = tokio::fs::metadata(archive).await?.len();
        tracing::info!(
            target: "microsandbox_checkpoint_timing",
            operation = "snapshot_materialize_child_unpack",
            disk_only,
            zstd = is_zstd,
            archive_bytes,
            total_us = total_started.elapsed().as_micros(),
            unpack_us,
            "direct archive child unpack timing"
        );

        let Some(inventory) = unpacked.inventory else {
            super::migration::normalize_staged(self.db().await?, &unpacked.manifest_dirs).await?;
            let imported =
                verify_imported_snapshots(self, &unpacked.manifest_dirs, &budget).await?;
            let head_index = select_head_snapshot(&imported)?;
            let head = &imported[head_index];
            let manifest = head.manifest().clone();
            let SnapshotState::File(file) = &manifest.state else {
                return Err(MicrosandboxError::unsupported(
                    Operation::SnapshotOps,
                    UnsupportedReason::NotAvailable(
                        "legacy checkpoint archive restore is not supported".into(),
                    ),
                ));
            };

            if disk_only {
                return Err(MicrosandboxError::InvalidConfig(
                    "disk_only requires a full snapshot with checkpoint state".into(),
                ));
            }

            if file.layers.len() != 1
                || file.disk_format != super::SnapshotFormat::Raw
                || file.filesystem != "ext4"
            {
                return Err(MicrosandboxError::unsupported(
                    Operation::SnapshotOps,
                    UnsupportedReason::NotAvailable(
                        "legacy child restore requires one raw ext4 layer".into(),
                    ),
                ));
            }

            let layer = file.head_layer().map_err(|error| {
                MicrosandboxError::SnapshotIntegrity(format!(
                    "invalid legacy archive closure: {error}"
                ))
            })?;

            tokio::fs::rename(head.layer_path(layer), child_stage.join(DEFAULT_UPPER_FILE)).await?;

            let (cache_operation, bundled_image) =
                install_staged_cache(cache_stage.path(), &cache_dir, &manifest).await?;

            for directory in unpacked.manifest_dirs {
                if directory.exists() {
                    tokio::fs::remove_dir_all(directory).await?;
                }
            }

            #[cfg(windows)]
            {
                drop(imported);
                remove_private_stage_leases(child_stage).await?;
            }

            return Ok(ArchiveChildMaterialization {
                cache_operation,
                bundled_image,
                manifest,
                checkpoint_restore: None,
                upper_layers: Vec::new(),
                disk_mounts: Vec::new(),
                required_bind_paths: Vec::new(),
            });
        };

        let member = inventory
            .members
            .iter()
            .find(|member| member.snapshot_id == inventory.head)
            .ok_or_else(|| {
                MicrosandboxError::SnapshotIntegrity("archive head is missing".into())
            })?;

        let descriptor_path = child_stage
            .join(&member.snapshot_id)
            .join(DESCRIPTOR_FILENAME);
        let descriptor_bytes = tokio::fs::read(&descriptor_path).await?;
        let manifest = microsandbox_image::snapshot::Manifest::from_bytes(&descriptor_bytes)
            .map_err(|error| MicrosandboxError::SnapshotIntegrity(error.to_string()))?;

        let descriptor_digest = manifest
            .digest()
            .map_err(|error| MicrosandboxError::SnapshotIntegrity(error.to_string()))?;

        if manifest.snapshot_id.as_str() != inventory.head
            || descriptor_digest != member.descriptor_digest
        {
            return Err(MicrosandboxError::SnapshotIntegrity(
                "archive head descriptor identity mismatch".into(),
            ));
        }

        // Bind authorization to the descriptor that supplied the destination settings.
        // The archive may have changed between inspection and extraction.
        if choices.portable_defaults_applied
            && choices
                .archive_manifest
                .as_ref()
                .map(|m| m.digest())
                .transpose()?
                .as_ref()
                != Some(&descriptor_digest)
        {
            return Err(MicrosandboxError::SnapshotIntegrity(
                "snapshot archive changed after configuration was built".into(),
            ));
        }
        let unsupported = choices.unsupported_for_restore(&manifest);
        if !unsupported.is_empty() {
            return Err(MicrosandboxError::unsupported(
                Operation::SnapshotOps,
                UnsupportedReason::NotAvailable(format!(
                    "snapshot requires unsupported runtime capabilities: {}",
                    unsupported.join(", ")
                )),
            ));
        }

        if let Some(caller_overrides) = caller_overrides {
            caller_overrides.validate_for_restore(
                manifest.scope,
                if disk_only {
                    crate::sandbox::config::SnapshotRestoreMode::DiskOnly
                } else {
                    crate::sandbox::config::SnapshotRestoreMode::Full
                },
            )?;
        }
        delta::resolve(self, &inventory, child_stage, cache_stage.path(), base).await?;
        // Extraction and dependency resolution leave private copies in child staging.
        let extracted_stage = child_stage.for_child_private_sources();

        if let SnapshotState::Checkpoint(state) = &manifest.state {
            let member_dir = child_stage.join(&member.snapshot_id);
            let extracted_closure = member_dir.join(CHECKPOINT_DIRECTORY);
            let checkpoint = CheckpointClosure::inspect_manifest(&extracted_closure, None)?;

            validate_checkpoint_owned_inventory(&manifest, &checkpoint)?;

            if disk_only {
                let materialized = super::materialize_checkpoint_disk_for_child(
                    &extracted_closure,
                    &state.checkpoint_root,
                    &state.checkpoint_id,
                    &extracted_stage,
                    &manifest.root_disk,
                    choices,
                    self.config().fs_state_limit(),
                )
                .await?;

                let (cache_operation, bundled_image) =
                    install_staged_cache(cache_stage.path(), &cache_dir, &manifest).await?;

                for member in &inventory.members {
                    let member_dir = child_stage.join(&member.snapshot_id);
                    if member_dir.exists() {
                        tokio::fs::remove_dir_all(member_dir).await?;
                    }
                }

                #[cfg(windows)]
                remove_private_stage_leases(child_stage).await?;

                let required_bind_paths =
                    crate::sandbox::external_bind_guest_paths(&checkpoint.resources)?;

                return Ok(ArchiveChildMaterialization {
                    cache_operation,
                    bundled_image,
                    manifest,
                    checkpoint_restore: None,
                    upper_layers: materialized.upper_layers,
                    disk_mounts: materialized.disk_mounts,
                    required_bind_paths,
                });
            }

            let child_closure = child_stage.join(".checkpoint-restore");
            tokio::fs::rename(&extracted_closure, &child_closure).await?;
            let materialized = super::materialize_checkpoint_child_state(
                &child_closure,
                &state.checkpoint_root,
                &state.checkpoint_id,
                child_stage,
                &manifest.root_disk,
                choices,
                self.config().fs_state_limit(),
            )
            .await?;

            let (cache_operation, bundled_image) =
                install_staged_cache(cache_stage.path(), &cache_dir, &manifest).await?;

            for member in &inventory.members {
                let member_dir = child_stage.join(&member.snapshot_id);
                if member_dir.exists() {
                    tokio::fs::remove_dir_all(member_dir).await?;
                }
            }

            #[cfg(windows)]
            remove_private_stage_leases(child_stage).await?;

            return Ok(ArchiveChildMaterialization {
                cache_operation,
                bundled_image,
                manifest,
                checkpoint_restore: Some(materialized.restore),
                upper_layers: materialized.upper_layers,
                disk_mounts: materialized.disk_mounts,
                required_bind_paths: Vec::new(),
            });
        }

        let SnapshotState::File(file) = &manifest.state else {
            unreachable!("snapshot state is closed")
        };

        if disk_only {
            return Err(MicrosandboxError::InvalidConfig(
                "disk_only requires a full snapshot with checkpoint state".into(),
            ));
        }

        if file.filesystem != "ext4" {
            return Err(MicrosandboxError::unsupported(
                Operation::SnapshotOps,
                UnsupportedReason::NotAvailable(
                    "child restore currently requires an ext4 file-state closure".into(),
                ),
            ));
        }

        let archive_layers = child_stage.join(".archive-layers");
        let sources = file
            .layers
            .iter()
            .map(|layer| RootfsUpperLayerConfig {
                path: archive_layers.join(
                    file.layer_path(layer)
                        .file_name()
                        .expect("canonical layer path has a filename"),
                ),
                format: match layer.format {
                    super::SnapshotFormat::Raw => "raw",
                    super::SnapshotFormat::Qcow2 => "qcow2",
                }
                .into(),
            })
            .collect::<Vec<_>>();
        let mut materialized = super::materialize_file_snapshot_for_child(
            &sources,
            file.virtual_size,
            &extracted_stage,
            &manifest.root_disk,
        )
        .await?;

        materialized.disk_mounts = super::materialize_owned_volumes(
            &manifest.owned_volumes()?,
            &child_stage.join(&member.snapshot_id),
            &extracted_stage,
            choices,
        )
        .await?;
        if archive_layers.exists() {
            tokio::fs::remove_dir_all(&archive_layers).await?;
        }

        let (cache_operation, bundled_image) =
            install_staged_cache(cache_stage.path(), &cache_dir, &manifest).await?;

        for member in &inventory.members {
            let member_dir = child_stage.join(&member.snapshot_id);
            if member_dir.exists() {
                tokio::fs::remove_dir_all(member_dir).await?;
            }
        }

        #[cfg(windows)]
        remove_private_stage_leases(child_stage).await?;

        Ok(ArchiveChildMaterialization {
            cache_operation,
            bundled_image,
            manifest,
            checkpoint_restore: None,
            upper_layers: materialized.upper_layers,
            disk_mounts: materialized.disk_mounts,
            required_bind_paths: Vec::new(),
        })
    }
}

impl ArchiveInventory {
    fn validate_metadata(&self) -> MicrosandboxResult<()> {
        if self.schema != "microsandbox.snapshot-archive/1" {
            return Err(MicrosandboxError::Custom(
                "unsupported archive inventory schema or artifact".into(),
            ));
        }

        if !matches!(self.completeness.as_str(), "boot-complete" | "dependent") {
            return Err(MicrosandboxError::unsupported(
                Operation::SnapshotOps,
                UnsupportedReason::NotAvailable(format!(
                    "snapshot archive completeness {} is not supported",
                    self.completeness
                )),
            ));
        }

        if self.requires.windows(2).any(|pair| pair[0] >= pair[1])
            || self.requires.iter().any(|requirement| {
                requirement != ARCHIVE_MEMBER_TRANSPORT_ALGORITHM
                    && !extensions::Extension::Dependencies.recognizes(requirement)
                    && !extensions::Extension::MemberNames.recognizes(requirement)
                    && requirement != GUEST_CLOCK_EXTENSION
            })
        {
            return Err(MicrosandboxError::unsupported(
                Operation::SnapshotOps,
                UnsupportedReason::NotAvailable(format!(
                    "snapshot archive requires unsupported extensions: {:?}",
                    self.requires
                )),
            ));
        }

        extensions::Extension::MemberNames.resolve(&self.extensions, &self.requires)?;
        delta::validate(self)?;

        Ok(())
    }
}

impl SparseMap {
    async fn read<R: AsyncRead + Unpin>(
        reader: &mut R,
        header: &Header,
        archived: u64,
    ) -> MicrosandboxResult<Self> {
        use tokio_tar::GnuExtSparseHeader;

        let gnu = header.as_gnu().ok_or_else(|| {
            MicrosandboxError::Custom("sparse entry does not carry a GNU header".into())
        })?;
        let realsize = gnu.real_size().map_err(|e| {
            MicrosandboxError::Custom(format!("sparse entry realsize unreadable: {e}"))
        })?;

        let mut map: Vec<(u64, u64)> = Vec::new();
        let mut push_slot = |slot: &tokio_tar::GnuSparseHeader| -> MicrosandboxResult<()> {
            if slot.is_empty() {
                return Ok(());
            }

            let offset = slot.offset().map_err(|e| {
                MicrosandboxError::Custom(format!("sparse map slot unreadable: {e}"))
            })?;
            let numbytes = slot.length().map_err(|e| {
                MicrosandboxError::Custom(format!("sparse map slot unreadable: {e}"))
            })?;

            map.push((offset, numbytes));

            Ok(())
        };

        for slot in &gnu.sparse {
            push_slot(slot)?;
        }

        let mut extended = gnu.is_extended();
        let mut block = [0u8; TAR_BLOCK as usize];

        while extended {
            if !read_record(reader, &mut block).await? {
                return Err(MicrosandboxError::Custom(
                    "archive truncated inside a sparse map".into(),
                ));
            }

            let mut ext = GnuExtSparseHeader::new();
            ext.as_mut_bytes().copy_from_slice(&block);

            for slot in &ext.sparse {
                push_slot(slot)?;
            }

            extended = ext.is_extended();
        }

        // The same invariants GNU tar's readers enforce: runs sorted and
        // non-overlapping, every run before the last 512-aligned, run bytes
        // sum to the entry size, and the map ends exactly at realsize.
        let mut logical_end: u64 = 0;
        let mut consumed: u64 = 0;

        for (offset, numbytes) in &map {
            if *numbytes != 0 && !consumed.is_multiple_of(TAR_BLOCK) {
                return Err(MicrosandboxError::Custom(
                    "sparse map data run not aligned to 512-byte record".into(),
                ));
            }

            if *offset < logical_end {
                return Err(MicrosandboxError::Custom(
                    "sparse map runs out of order or overlapping".into(),
                ));
            }
            logical_end = offset.checked_add(*numbytes).ok_or_else(|| {
                MicrosandboxError::Custom("sparse map run overflows file size".into())
            })?;
            consumed = consumed.checked_add(*numbytes).ok_or_else(|| {
                MicrosandboxError::Custom("sparse map bytes overflow entry size".into())
            })?;
        }

        if logical_end != realsize {
            return Err(MicrosandboxError::Custom(
                "sparse map does not end at the entry's realsize".into(),
            ));
        }

        if consumed != archived {
            return Err(MicrosandboxError::Custom(
                "sparse map bytes disagree with the entry size".into(),
            ));
        }

        Ok(Self {
            len: realsize,
            archived,
            segments: map,
        })
    }

    /// Map entries for the GNU header: the data segments, plus the
    /// zero-length terminator GNU tar uses to mark a trailing hole.
    fn entries(&self) -> Vec<(u64, u64)> {
        let mut entries = self.segments.clone();
        let end = entries.last().map(|(off, sz)| off + sz).unwrap_or(0);
        if end < self.len {
            entries.push((self.len, 0));
        }
        entries
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl<R> AsyncRead for TransportHashingReader<R>
where
    R: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let read = &buf.filled()[before..];
                self.hasher.update(read);
                self.bytes_read += read.len() as u64;
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Bundle a snapshot artifact (and optionally its ancestors / image
/// cache) into an archive at `out`.
pub(super) async fn save_snapshot(
    local: &LocalContext,
    name_or_path: &str,
    out: &Path,
    opts: SaveOpts,
) -> MicrosandboxResult<()> {
    save_snapshot_expected(local, name_or_path, out, opts, None).await
}

pub(crate) async fn save_snapshot_expected(
    local: &LocalContext,
    name_or_path: &str,
    out: &Path,
    opts: SaveOpts,
    expected: Option<&str>,
) -> MicrosandboxResult<()> {
    save_archive(local, name_or_path, out, opts, expected, None).await
}

pub(super) async fn save_archive(
    local: &LocalContext,
    name_or_path: &str,
    out: &Path,
    opts: SaveOpts,
    expected: Option<&str>,
    recipients: Option<&[String]>,
) -> MicrosandboxResult<()> {
    let total_started = Instant::now();
    let resolve_started = Instant::now();
    // Collect the artifact dirs we need to ship: the head snapshot
    // and (optionally) all ancestors via their stable snapshot IDs.
    let head = store::open_snapshot_leased(local, name_or_path).await?;
    if expected.is_some_and(|expected| expected != head.digest()) {
        return Err(MicrosandboxError::SnapshotIntegrity(
            "snapshot handle refers to a replaced artifact".into(),
        ));
    }
    let dependencies = delta::selection(local, &head, &opts).await?;
    let mut parents: Vec<Snapshot> = Vec::new();

    if opts.with_parents {
        let mut current = head.clone();
        let mut visited = HashSet::from([head.id().to_string()]);
        while let Some(parent_id) = current.manifest().parent.clone() {
            if !visited.insert(parent_id.to_string()) {
                return Err(MicrosandboxError::SnapshotIntegrity(format!(
                    "snapshot parent chain contains a cycle at {parent_id}"
                )));
            }
            let parent_path = resolve_parent_artifact(local, &current, parent_id.as_str()).await?;
            let parent =
                store::open_snapshot_leased(local, parent_path.to_string_lossy().as_ref()).await?;
            if parent.id() != &parent_id {
                return Err(MicrosandboxError::SnapshotIntegrity(format!(
                    "snapshot parent path contains {}, expected {parent_id}",
                    parent.id()
                )));
            }
            parents.push(parent.clone());
            current = parent;
        }
    }
    parents.reverse();

    let mut snapshots = parents;
    snapshots.push(head.clone());
    extensions::validate_export(&snapshots, opts.compatibility)?;

    let encryptor = recipients.map(encryption::encryptor).transpose()?;
    let credentials = match recipients {
        Some(keys) => encryption::export_credentials(local, &snapshots, keys)?,
        None => BTreeMap::new(),
    };
    // Optional image cache bundling.
    let mut cache_files: Vec<(PathBuf, String)> = Vec::new();
    let mut admitted_metadata = None;
    let image_cache_dir = if opts.with_image {
        super::cache_binding::read_managed(local, head.path(), head.digest())?
    } else {
        None
    };
    let cache_dir = local.resolve_image_cache_dir(image_cache_dir.as_deref())?;
    let cache_operation = microsandbox_image::GlobalCache::new_async(&cache_dir)
        .await?
        .operation();
    if opts.with_image {
        let img_digest_str = head.manifest().image.manifest_digest.clone();
        let img_digest: microsandbox_image::Digest = img_digest_str
            .parse()
            .map_err(|e| MicrosandboxError::Custom(format!("invalid image digest: {e}")))?;
        let cache = cache_operation.clone();

        let image_ref: microsandbox_image::Reference =
            head.manifest().image.reference.parse().map_err(|e| {
                MicrosandboxError::Custom(format!("invalid snapshot image reference: {e}"))
            })?;
        let pinned_ref = microsandbox_image::Reference::with_digest(
            image_ref.registry().to_owned(),
            image_ref.repository().to_owned(),
            img_digest_str,
        );
        // Flat snapshots already own their complete root. A bundled ancestor
        // can still require the complete layered backing.
        let materialization = if snapshots.iter().any(|snapshot| {
            snapshot.manifest().root_disk != microsandbox_image::snapshot::SnapshotRootDisk::Flat
        }) {
            microsandbox_image::RootfsMaterialization::Layered
        } else {
            microsandbox_image::RootfsMaterialization::Flat
        };
        let (_, metadata) = microsandbox_image::Registry::pull_snapshot_cached_allow_restricted(
            &cache,
            &[pinned_ref, image_ref.clone()],
            &img_digest,
            materialization,
        )
        .await?
        .ok_or_else(|| {
            MicrosandboxError::Custom(format!(
                "pinned image backing is missing from cache for {}",
                head.manifest().image.reference
            ))
        })?;

        // The tag can change after admission. Bundle the metadata we actually validated,
        // not a later reopen of that mutable pathname alongside the old generation's layers.
        // Strip host-local auth provenance so portable archives never claim anonymous registry access.
        let staging = tempfile::tempdir_in(cache.tmp_dir())?;
        let metadata_path = staging
            .path()
            .join(cache.image_metadata_path(&image_ref).file_name().unwrap());
        std::fs::write(&metadata_path, serde_json::to_vec(&metadata)?)?;
        admitted_metadata = Some(staging);
        push_required_cache_file(&mut cache_files, &metadata_path, "manifests")?;

        if materialization == microsandbox_image::RootfsMaterialization::Layered {
            let fsmeta = cache.fsmeta_erofs_path(&img_digest);
            push_required_cache_file(&mut cache_files, &fsmeta, "fsmeta")?;

            let vmdk = cache.vmdk_path(&img_digest);
            push_required_cache_file(&mut cache_files, &vmdk, "vmdk")?;

            let mut seen_layers = HashSet::new();
            for layer in &metadata.layers {
                let diff_id: microsandbox_image::Digest = layer.diff_id.parse().map_err(|e| {
                    MicrosandboxError::Custom(format!("invalid cached layer diff_id: {e}"))
                })?;
                let layer_path = cache.layer_erofs_path(&diff_id);
                if seen_layers.insert(layer_path.clone()) {
                    push_required_cache_file(&mut cache_files, &layer_path, "layers")?;
                }
            }
        }
    }
    let _admitted_metadata = admitted_metadata;
    let resolve_us = resolve_started.elapsed().as_micros();

    // Write the archive.
    if let Some(parent) = out.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        tokio::fs::create_dir_all(parent).await?;
    }
    let temp_out = archive_temp_path(out)?;
    let out_file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp_out)
        .await?;
    let write_started = Instant::now();
    let write_result: MicrosandboxResult<()> = async {
        use tokio_util::compat::{FuturesAsyncWriteCompatExt, TokioAsyncWriteCompatExt};
        // Compression precedes encryption. Closing the outer writer also
        // finalizes the last authenticated chunk before publishing the file.
        let out_file: Box<dyn tokio::io::AsyncWrite + Send + Unpin> = match encryptor {
            Some(cipher) => Box::new(
                cipher
                    .wrap_async_output(out_file.compat_write())
                    .await?
                    .compat_write(),
            ),
            None => Box::new(out_file),
        };
        if opts.plain_tar {
            let mut builder = Builder::new(out_file);
            // Entry writers retain hashing and sparse-I/O buffers across await
            // points. Keep that state off Windows' smaller worker stack.
            Box::pin(write_archive_entries(
                &mut builder,
                &snapshots,
                &cache_files,
                &opts,
                dependencies.as_ref(),
                credentials,
                local.config().fs_state_limit(),
            ))
            .await?;
            let mut inner = builder.into_inner().await?;
            tokio::io::AsyncWriteExt::shutdown(&mut inner).await?;
        } else {
            let writer = ZstdEncoder::new(out_file);
            let mut builder = Builder::new(writer);
            Box::pin(write_archive_entries(
                &mut builder,
                &snapshots,
                &cache_files,
                &opts,
                dependencies.as_ref(),
                credentials,
                local.config().fs_state_limit(),
            ))
            .await?;
            let mut inner = builder.into_inner().await?;
            tokio::io::AsyncWriteExt::shutdown(&mut inner).await?;
        }
        Ok(())
    }
    .await;
    if let Err(error) = write_result {
        let _ = tokio::fs::remove_file(&temp_out).await;
        return Err(error);
    }
    let write_us = write_started.elapsed().as_micros();
    let durable_started = Instant::now();
    let durable = tokio::fs::OpenOptions::new()
        .read(true)
        // FlushFileBuffers requires a write-capable handle on Windows.
        .write(true)
        .open(&temp_out)
        .await?;
    durable.sync_all().await?;
    // Windows will not replace a file while this durability handle is still
    // open. Close it explicitly before the atomic rename; relying on the
    // function-scope drop kept the source locked until after MoveFileExW.
    drop(durable);
    replace_archive(&temp_out, out).await?;
    #[cfg(unix)]
    if let Some(parent) = out.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        std::fs::File::open(parent)?.sync_all()?;
    }
    let durable_us = durable_started.elapsed().as_micros();
    let archive_bytes = tokio::fs::metadata(out).await?.len();
    tracing::info!(
        target: "microsandbox_checkpoint_timing",
        operation = "snapshot_save_archive",
        source = name_or_path,
        plain_tar = opts.plain_tar,
        with_image = opts.with_image,
        with_parents = opts.with_parents,
        snapshot_count = snapshots.len(),
        cache_file_count = cache_files.len(),
        archive_bytes,
        total_us = total_started.elapsed().as_micros(),
        resolve_us,
        write_us,
        durable_us,
        "snapshot archive save timing"
    );

    Ok(())
}

/// Stream one freshly captured file snapshot directly into an archive.
///
/// The payload is read from the sandbox's pinned upper file and is never copied
/// into an installed snapshot directory or added to `snapshot_index`.
#[allow(clippy::too_many_arguments)]
pub(in crate::context::local) async fn save_direct_file_snapshot(
    manifest: &microsandbox_image::snapshot::Manifest,
    labels: &BTreeMap<String, String>,
    suggested_name: &str,
    source_layers: &[PathBuf],
    owned_source: Option<&Path>,
    out: &Path,
    plain_tar: bool,
    force: bool,
) -> MicrosandboxResult<()> {
    let total_started = Instant::now();
    manifest.validate().map_err(|error| {
        MicrosandboxError::SnapshotIntegrity(format!("invalid direct snapshot: {error}"))
    })?;
    let SnapshotState::File(file) = &manifest.state else {
        return Err(MicrosandboxError::unsupported(
            Operation::SnapshotOps,
            UnsupportedReason::NotAvailable(
                "direct checkpoint archives require full capture support".into(),
            ),
        ));
    };
    if file.layers.len() != source_layers.len() {
        return Err(MicrosandboxError::SnapshotIntegrity(
            "direct snapshot layer sources do not match the descriptor".into(),
        ));
    }
    if out.exists() && !force {
        return Err(MicrosandboxError::SnapshotAlreadyExists(
            out.display().to_string(),
        ));
    }
    if let Some(parent) = out.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        tokio::fs::create_dir_all(parent).await?;
    }
    let temp_out = archive_temp_path(out)?;
    let out_file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp_out)
        .await?;
    let write_started = Instant::now();
    let write_result: MicrosandboxResult<()> = async {
        if plain_tar {
            let mut builder = Builder::new(out_file);
            write_direct_archive_entries(
                &mut builder,
                manifest,
                labels,
                suggested_name,
                source_layers,
                owned_source,
            )
            .await?;
            let mut inner = builder.into_inner().await?;
            tokio::io::AsyncWriteExt::shutdown(&mut inner).await?;
        } else {
            let writer = ZstdEncoder::new(out_file);
            let mut builder = Builder::new(writer);
            write_direct_archive_entries(
                &mut builder,
                manifest,
                labels,
                suggested_name,
                source_layers,
                owned_source,
            )
            .await?;
            let mut inner = builder.into_inner().await?;
            tokio::io::AsyncWriteExt::shutdown(&mut inner).await?;
        }
        Ok(())
    }
    .await;
    if let Err(error) = write_result {
        let _ = tokio::fs::remove_file(&temp_out).await;
        return Err(error);
    }
    let write_us = write_started.elapsed().as_micros();
    let durable_started = Instant::now();
    let durable = tokio::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&temp_out)
        .await?;
    durable.sync_all().await?;
    drop(durable);
    replace_archive(&temp_out, out).await?;
    #[cfg(unix)]
    if let Some(parent) = out.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        std::fs::File::open(parent)?.sync_all()?;
    }
    let durable_us = durable_started.elapsed().as_micros();
    let archive_bytes = tokio::fs::metadata(out).await?.len();
    tracing::info!(
        target: "microsandbox_checkpoint_timing",
        operation = "snapshot_write_direct_file_archive",
        plain_tar,
        archive_bytes,
        total_us = total_started.elapsed().as_micros(),
        write_us,
        durable_us,
        "direct file snapshot archive write timing"
    );
    Ok(())
}

/// Stream one freshly captured full checkpoint directly into an archive.
///
/// The runtime-owned checkpoint closure is read as the archive payload. No installed snapshot
/// artifact or snapshot-index row is created.
#[allow(clippy::too_many_arguments)]
pub(in crate::context::local) async fn save_direct_checkpoint_snapshot(
    manifest: &microsandbox_image::snapshot::Manifest,
    labels: &BTreeMap<String, String>,
    suggested_name: &str,
    checkpoint_closure: &Path,
    out: &Path,
    plain_tar: bool,
    force: bool,
    fs_state_limit: usize,
) -> MicrosandboxResult<()> {
    let total_started = Instant::now();
    manifest.validate().map_err(|error| {
        MicrosandboxError::SnapshotIntegrity(format!("invalid direct checkpoint: {error}"))
    })?;
    let SnapshotState::Checkpoint(_) = &manifest.state else {
        return Err(MicrosandboxError::InvalidConfig(
            "direct checkpoint archive requires checkpoint state".into(),
        ));
    };
    if out.exists() && !force {
        return Err(MicrosandboxError::SnapshotAlreadyExists(
            out.display().to_string(),
        ));
    }
    if let Some(parent) = out.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        tokio::fs::create_dir_all(parent).await?;
    }
    let temp_out = archive_temp_path(out)?;
    let out_file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp_out)
        .await?;
    let write_started = Instant::now();
    let write_result: MicrosandboxResult<()> = async {
        if plain_tar {
            let mut builder = Builder::new(out_file);
            write_direct_checkpoint_archive_entries(
                &mut builder,
                manifest,
                labels,
                suggested_name,
                checkpoint_closure,
                fs_state_limit,
            )
            .await?;
            let mut inner = builder.into_inner().await?;
            tokio::io::AsyncWriteExt::shutdown(&mut inner).await?;
        } else {
            let writer = ZstdEncoder::new(out_file);
            let mut builder = Builder::new(writer);
            write_direct_checkpoint_archive_entries(
                &mut builder,
                manifest,
                labels,
                suggested_name,
                checkpoint_closure,
                fs_state_limit,
            )
            .await?;
            let mut inner = builder.into_inner().await?;
            tokio::io::AsyncWriteExt::shutdown(&mut inner).await?;
        }
        Ok(())
    }
    .await;
    if let Err(error) = write_result {
        let _ = tokio::fs::remove_file(&temp_out).await;
        return Err(error);
    }
    let write_us = write_started.elapsed().as_micros();
    let durable_started = Instant::now();
    let durable = tokio::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&temp_out)
        .await?;
    durable.sync_all().await?;
    drop(durable);
    replace_archive(&temp_out, out).await?;
    #[cfg(unix)]
    if let Some(parent) = out.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        std::fs::File::open(parent)?.sync_all()?;
    }
    let durable_us = durable_started.elapsed().as_micros();
    let archive_bytes = tokio::fs::metadata(out).await?.len();
    tracing::info!(
        target: "microsandbox_checkpoint_timing",
        operation = "snapshot_write_direct_checkpoint_archive",
        plain_tar,
        archive_bytes,
        total_us = total_started.elapsed().as_micros(),
        write_us,
        durable_us,
        "direct checkpoint snapshot archive write timing"
    );
    Ok(())
}

async fn write_direct_archive_entries<W>(
    builder: &mut Builder<W>,
    manifest: &microsandbox_image::snapshot::Manifest,
    labels: &BTreeMap<String, String>,
    suggested_name: &str,
    source_layers: &[PathBuf],
    owned_source: Option<&Path>,
) -> MicrosandboxResult<()>
where
    W: tokio::io::AsyncWrite + Unpin + Send,
{
    let descriptor_bytes = manifest.to_canonical_bytes().map_err(|error| {
        MicrosandboxError::SnapshotIntegrity(format!("descriptor serialize: {error}"))
    })?;
    let descriptor_digest = manifest.digest().map_err(|error| {
        MicrosandboxError::SnapshotIntegrity(format!("descriptor digest: {error}"))
    })?;
    let descriptor_path = format!("snapshots/{}/{DESCRIPTOR_FILENAME}", manifest.snapshot_id);
    let mut descriptor_hasher = archive_transport_hasher(
        "snapshot-descriptor",
        &descriptor_path,
        descriptor_bytes.len() as u64,
        descriptor_bytes.len() as u64,
        &[],
    );
    descriptor_hasher.update(&descriptor_bytes);
    append_bytes(builder, &descriptor_path, &descriptor_bytes).await?;

    let file = manifest.state.as_file().expect("validated file descriptor");
    let mut entries = vec![ArchiveEntry {
        path: descriptor_path.clone(),
        owner_snapshot: Some(manifest.snapshot_id.to_string()),
        kind: "snapshot-descriptor".into(),
        included: true,
        encoded_size: descriptor_bytes.len() as u64,
        apparent_size: descriptor_bytes.len() as u64,
        sparse_ranges: Vec::new(),
        integrity: Some(UpperIntegrity::Sha256 {
            digest: descriptor_digest.clone(),
        }),
        transport_integrity: Some(finish_archive_transport(descriptor_hasher)),
    }];
    for (index, (layer, source_layer)) in file.layers.iter().zip(source_layers).enumerate() {
        let layer_path = portable_archive_path(&file.layer_path(layer))?;
        let prefix = if index > 0 {
            microsandbox_image::checkpoint::relocated_qcow2_header(
                source_layer,
                &file.layer_path(&file.layers[index - 1]),
            )?
        } else {
            Vec::new()
        };
        let layer_transport = append_artifact_file_with_prefix(
            builder,
            source_layer,
            &layer_path,
            "file-payload",
            &prefix,
        )
        .await?;
        entries.push(ArchiveEntry {
            path: layer_path,
            owner_snapshot: Some(manifest.snapshot_id.to_string()),
            kind: "file-payload".into(),
            included: true,
            encoded_size: layer_transport.encoded_size,
            apparent_size: layer_transport.apparent_size,
            integrity: layer.payload.integrity.clone(),
            sparse_ranges: layer_transport.sparse_ranges,
            transport_integrity: Some(layer_transport.transport_integrity),
        });
    }
    let owned_volumes = manifest.owned_volumes()?;
    if !owned_volumes.is_empty() {
        let source = owned_source.ok_or_else(|| {
            MicrosandboxError::SnapshotIntegrity(
                "direct snapshot has no owned payload source".into(),
            )
        })?;
        for member in owned::members(manifest.snapshot_id.as_str(), source, &owned_volumes, false)?
        {
            let written =
                append_artifact_file(builder, &member.source, &member.archive_path, member.kind)
                    .await?;
            entries.push(ArchiveEntry {
                path: member.archive_path,
                owner_snapshot: Some(manifest.snapshot_id.to_string()),
                kind: member.kind.into(),
                included: true,
                encoded_size: written.encoded_size,
                apparent_size: written.apparent_size,
                sparse_ranges: written.sparse_ranges,
                integrity: None,
                transport_integrity: Some(written.transport_integrity),
            });
        }
    }
    if !labels.is_empty() {
        let metadata_bytes = super::metadata::encode(labels)?;
        let metadata_path = format!(
            "snapshots/{}/{}",
            manifest.snapshot_id,
            super::metadata::METADATA_FILENAME
        );
        let metadata_digest = format!("sha256:{}", hex::encode(Sha256::digest(&metadata_bytes)));
        let mut metadata_hasher = archive_transport_hasher(
            "snapshot-metadata",
            &metadata_path,
            metadata_bytes.len() as u64,
            metadata_bytes.len() as u64,
            &[],
        );
        metadata_hasher.update(&metadata_bytes);
        append_bytes(builder, &metadata_path, &metadata_bytes).await?;
        entries.push(ArchiveEntry {
            path: metadata_path,
            owner_snapshot: Some(manifest.snapshot_id.to_string()),
            kind: "snapshot-metadata".into(),
            included: true,
            encoded_size: metadata_bytes.len() as u64,
            apparent_size: metadata_bytes.len() as u64,
            sparse_ranges: Vec::new(),
            integrity: Some(UpperIntegrity::Sha256 {
                digest: metadata_digest,
            }),
            transport_integrity: Some(finish_archive_transport(metadata_hasher)),
        });
    }
    entries.sort_by(|left, right| left.path.cmp(&right.path));
    let inventory = ArchiveInventory {
        schema: "microsandbox.snapshot-archive/1".into(),
        head: manifest.snapshot_id.to_string(),
        suggested_name: Some(suggested_name.to_string()),
        completeness: "boot-complete".into(),
        members: vec![ArchiveSnapshot {
            snapshot_id: manifest.snapshot_id.to_string(),
            descriptor_path,
            descriptor_digest,
        }],
        limits: ArchiveLimits {
            entry_count: entries.len() as u64,
            encoded_bytes: entries.iter().map(|entry| entry.encoded_size).sum(),
            apparent_bytes: entries.iter().map(|entry| entry.apparent_size).sum(),
        },
        entries,
        extensions: BTreeMap::new(),
        requires: archive_requires(manifest)?,
    };
    let inventory_bytes = serde_json::to_vec(&inventory).map_err(|error| {
        MicrosandboxError::Custom(format!("serialize archive inventory: {error}"))
    })?;
    append_bytes(builder, "archive.json", &inventory_bytes).await
}

async fn write_direct_checkpoint_archive_entries<W>(
    builder: &mut Builder<W>,
    manifest: &microsandbox_image::snapshot::Manifest,
    labels: &BTreeMap<String, String>,
    suggested_name: &str,
    checkpoint_closure: &Path,
    fs_state_limit: usize,
) -> MicrosandboxResult<()>
where
    W: tokio::io::AsyncWrite + Unpin + Send,
{
    let descriptor_bytes = manifest.to_canonical_bytes().map_err(|error| {
        MicrosandboxError::SnapshotIntegrity(format!("descriptor serialize: {error}"))
    })?;
    let descriptor_digest = manifest.digest().map_err(|error| {
        MicrosandboxError::SnapshotIntegrity(format!("descriptor digest: {error}"))
    })?;
    let descriptor_path = format!("snapshots/{}/{DESCRIPTOR_FILENAME}", manifest.snapshot_id);
    let mut descriptor_hasher = archive_transport_hasher(
        "snapshot-descriptor",
        &descriptor_path,
        descriptor_bytes.len() as u64,
        descriptor_bytes.len() as u64,
        &[],
    );
    descriptor_hasher.update(&descriptor_bytes);
    append_bytes(builder, &descriptor_path, &descriptor_bytes).await?;
    let mut entries = vec![ArchiveEntry {
        path: descriptor_path.clone(),
        owner_snapshot: Some(manifest.snapshot_id.to_string()),
        kind: "snapshot-descriptor".into(),
        included: true,
        encoded_size: descriptor_bytes.len() as u64,
        apparent_size: descriptor_bytes.len() as u64,
        sparse_ranges: Vec::new(),
        integrity: Some(UpperIntegrity::Sha256 {
            digest: descriptor_digest.clone(),
        }),
        transport_integrity: Some(finish_archive_transport(descriptor_hasher)),
    }];

    let SnapshotState::Checkpoint(state) = &manifest.state else {
        unreachable!("caller validates checkpoint state")
    };
    for member in checkpoint_archive_members(
        manifest.snapshot_id.as_str(),
        checkpoint_closure,
        &state.checkpoint_root,
        manifest,
        fs_state_limit,
    )? {
        let written =
            append_artifact_file(builder, &member.source, &member.archive_path, member.kind)
                .await?;
        entries.push(ArchiveEntry {
            path: member.archive_path,
            owner_snapshot: Some(manifest.snapshot_id.to_string()),
            kind: member.kind.into(),
            included: true,
            encoded_size: written.encoded_size,
            apparent_size: written.apparent_size,
            sparse_ranges: written.sparse_ranges,
            integrity: None,
            transport_integrity: Some(written.transport_integrity),
        });
    }
    if !labels.is_empty() {
        let metadata_bytes = super::metadata::encode(labels)?;
        let metadata_path = format!(
            "snapshots/{}/{}",
            manifest.snapshot_id,
            super::metadata::METADATA_FILENAME
        );
        let metadata_digest = format!("sha256:{}", hex::encode(Sha256::digest(&metadata_bytes)));
        let mut metadata_hasher = archive_transport_hasher(
            "snapshot-metadata",
            &metadata_path,
            metadata_bytes.len() as u64,
            metadata_bytes.len() as u64,
            &[],
        );
        metadata_hasher.update(&metadata_bytes);
        append_bytes(builder, &metadata_path, &metadata_bytes).await?;
        entries.push(ArchiveEntry {
            path: metadata_path,
            owner_snapshot: Some(manifest.snapshot_id.to_string()),
            kind: "snapshot-metadata".into(),
            included: true,
            encoded_size: metadata_bytes.len() as u64,
            apparent_size: metadata_bytes.len() as u64,
            sparse_ranges: Vec::new(),
            integrity: Some(UpperIntegrity::Sha256 {
                digest: metadata_digest,
            }),
            transport_integrity: Some(finish_archive_transport(metadata_hasher)),
        });
    }
    entries.sort_by(|left, right| left.path.cmp(&right.path));
    let inventory = ArchiveInventory {
        schema: "microsandbox.snapshot-archive/1".into(),
        head: manifest.snapshot_id.to_string(),
        suggested_name: Some(suggested_name.to_string()),
        completeness: "boot-complete".into(),
        members: vec![ArchiveSnapshot {
            snapshot_id: manifest.snapshot_id.to_string(),
            descriptor_path,
            descriptor_digest,
        }],
        limits: ArchiveLimits {
            entry_count: entries.len() as u64,
            encoded_bytes: entries.iter().map(|entry| entry.encoded_size).sum(),
            apparent_bytes: entries.iter().map(|entry| entry.apparent_size).sum(),
        },
        entries,
        extensions: BTreeMap::new(),
        requires: archive_requires(manifest)?,
    };
    let inventory_bytes = serde_json::to_vec(&inventory).map_err(|error| {
        MicrosandboxError::Custom(format!("serialize archive inventory: {error}"))
    })?;
    append_bytes(builder, "archive.json", &inventory_bytes).await
}

/// Unpack an archive into `dest` (defaults to the configured snapshots
/// dir). Image-cache entries (`cache/...`) are routed into the global
/// cache. Returns a handle for the head (last-listed) snapshot.
pub(super) async fn load_snapshot(
    local: &LocalContext,
    archive: &Path,
    dest: Option<&Path>,
) -> MicrosandboxResult<SnapshotHandle> {
    load_snapshot_with_base(local, archive, dest, None).await
}

pub(super) async fn load_snapshot_with_base(
    local: &LocalContext,
    archive: &Path,
    dest: Option<&Path>,
    base: Option<&str>,
) -> MicrosandboxResult<SnapshotHandle> {
    load_snapshot_with_options(
        local,
        archive,
        LoadOpts {
            dest: dest.map(Path::to_path_buf),
            base: base.map(str::to_string),
            ..Default::default()
        },
    )
    .await
}

pub(super) async fn load_snapshot_with_options(
    local: &LocalContext,
    archive: &Path,
    opts: LoadOpts,
) -> MicrosandboxResult<SnapshotHandle> {
    let mut loaded = batch::load(local, &[archive.to_path_buf()], opts)
        .await?
        .heads;
    Ok(loaded.remove(0))
}

/// Resolve all supplied archives together, publishing their members into one group.
pub(super) async fn load_snapshots(
    local: &LocalContext,
    archives: &[PathBuf],
    opts: LoadOpts,
) -> MicrosandboxResult<Vec<SnapshotHandle>> {
    Ok(batch::load(local, archives, opts).await?.heads)
}

/// Import with complete operation-specific membership and head reporting.
pub(super) async fn load_group(
    local: &LocalContext,
    archives: &[PathBuf],
    opts: LoadOpts,
) -> MicrosandboxResult<ImportedBatch> {
    batch::load(local, archives, opts).await
}

pub(super) async fn load_encrypted(
    local: &LocalContext,
    archives: &[PathBuf],
    opts: LoadOpts,
    identity: &Path,
) -> MicrosandboxResult<ImportedBatch> {
    let keys = encryption::read_identities(identity)?;
    batch::load_with_identities(local, archives, opts, Some(keys)).await
}

/// Consume a current archive directly into a child sandbox's staging directory.
///
/// The archive layer is streamed once into operation-owned staging and renamed
/// to `upper.ext4`; no installed snapshot artifact or index row is published.
#[cfg(test)]
pub(crate) async fn materialize_archive_for_child(
    local: &LocalContext,
    archive: &Path,
    child_stage: &Path,
    disk_only: bool,
) -> MicrosandboxResult<ArchiveChildMaterialization> {
    materialize_archive_for_child_with_base(
        local,
        archive,
        child_stage,
        disk_only,
        None,
        &Default::default(),
    )
    .await
}

#[cfg(test)]
pub(crate) async fn materialize_archive_for_child_with_base(
    local: &LocalContext,
    archive: &Path,
    child_stage: &Path,
    disk_only: bool,
    base: Option<&str>,
    choices: &crate::sandbox::restore_resources::RestoreResources,
) -> MicrosandboxResult<ArchiveChildMaterialization> {
    use crate::context::local::creation::CreationStorage;

    local
        .materialize_archive_for_child(
            archive,
            &CreationStorage::for_test(child_stage),
            disk_only,
            base,
            choices,
            Default::default(),
            None,
        )
        .await
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

#[cfg(windows)]
async fn remove_private_stage_leases(child_stage: &Path) -> MicrosandboxResult<()> {
    let path = child_stage.join(".msb-leases");
    match tokio::fs::symlink_metadata(&path).await {
        Ok(metadata) if metadata.file_type().is_dir() => {
            // This unique archive stage has no external readers. Its transient locks must
            // not become permanent files when the stage becomes a sandbox directory.
            tokio::fs::remove_dir_all(path).await?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Ok(_) => {
            return Err(MicrosandboxError::SnapshotIntegrity(
                "private archive lease path is not a directory".into(),
            ));
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

async fn write_archive_entries<W>(
    builder: &mut Builder<W>,
    snapshots: &[Snapshot],
    cache_files: &[(PathBuf, String)],
    opts: &SaveOpts,
    dependencies: Option<&delta::Dependencies>,
    credentials: BTreeMap<String, String>,
    fs_state_limit: usize,
) -> MicrosandboxResult<()>
where
    W: tokio::io::AsyncWrite + Unpin + Send,
{
    // The export resolves parents first and appends its selected head last.
    let head = snapshots
        .last()
        .ok_or_else(|| MicrosandboxError::InvalidConfig("archive has no snapshots".into()))?;
    let checkpoint_members = collect_checkpoint_archive_members(snapshots, fs_state_limit)?;
    let mut inventory =
        build_archive_inventory(snapshots, cache_files, head, opts, &checkpoint_members).await?;
    if !credentials.is_empty() {
        inventory.extensions.insert(
            encryption::CREDENTIALS.into(),
            serde_json::to_value(credentials)?,
        );
    }
    if let Some(dependencies) = dependencies {
        delta::apply(&mut inventory, dependencies)?;
    }
    extensions::write_dialect(&mut inventory, opts.compatibility)?;

    // The inventory is also the write allowlist. Never sweep artifact
    // directories: migration backups, locks, journals and unknown files are
    // intentionally not exportable. Member hashes are filled while these
    // required writes consume the source; archive.json is written last so an
    // unshared payload needs no preparatory content pass. Shared file layers were
    // checked for matching contents during inventory construction.
    let mut written_file_layers = HashSet::new();
    for snapshot in snapshots {
        let snapshot_id = snapshot.id().as_str();
        // The reader may project a previous descriptor without rewriting its
        // source file. Export the same canonical representation the inventory hashes.
        let descriptor = snapshot.manifest().to_canonical_bytes()?;
        let descriptor_name = format!("snapshots/{snapshot_id}/{DESCRIPTOR_FILENAME}");
        let size = descriptor.len() as u64;
        let mut hasher =
            archive_transport_hasher("snapshot-descriptor", &descriptor_name, size, size, &[]);
        hasher.update(&descriptor);
        append_bytes(builder, &descriptor_name, &descriptor).await?;
        set_archive_transport(
            &mut inventory,
            &descriptor_name,
            WrittenArchiveMember {
                encoded_size: size,
                apparent_size: size,
                transport_integrity: finish_archive_transport(hasher),
                sparse_ranges: Vec::new(),
            },
        )?;
        if !snapshot.labels().is_empty() {
            let metadata_name = format!(
                "snapshots/{snapshot_id}/{}",
                super::metadata::METADATA_FILENAME
            );
            let metadata_bytes = super::metadata::encode(snapshot.labels())?;
            let mut hasher = archive_transport_hasher(
                "snapshot-metadata",
                &metadata_name,
                metadata_bytes.len() as u64,
                metadata_bytes.len() as u64,
                &[],
            );
            hasher.update(&metadata_bytes);
            append_bytes(builder, &metadata_name, &metadata_bytes).await?;
            set_archive_transport(
                &mut inventory,
                &metadata_name,
                WrittenArchiveMember {
                    encoded_size: metadata_bytes.len() as u64,
                    apparent_size: metadata_bytes.len() as u64,
                    transport_integrity: finish_archive_transport(hasher),
                    sparse_ranges: Vec::new(),
                },
            )?;
        }
        match &snapshot.manifest().state {
            SnapshotState::File(file) => {
                for layer in &file.layers {
                    let payload_name = portable_archive_path(&file.layer_path(layer))?;
                    if inventory
                        .entries
                        .iter()
                        .any(|entry| entry.path == payload_name && !entry.included)
                    {
                        continue;
                    }
                    if !written_file_layers.insert(payload_name.clone()) {
                        continue;
                    }
                    let written = append_artifact_file(
                        builder,
                        &snapshot.layer_path(layer),
                        &payload_name,
                        "file-payload",
                    )
                    .await?;
                    set_archive_transport(&mut inventory, &payload_name, written)?;
                }
                for member in checkpoint_members.get(snapshot_id).into_iter().flatten() {
                    if inventory
                        .entries
                        .iter()
                        .any(|entry| entry.path == member.archive_path && !entry.included)
                    {
                        continue;
                    }
                    let written = append_artifact_file(
                        builder,
                        &member.source,
                        &member.archive_path,
                        member.kind,
                    )
                    .await?;
                    set_archive_transport(&mut inventory, &member.archive_path, written)?;
                }
            }
            SnapshotState::Checkpoint(_) => {
                for member in checkpoint_members
                    .get(snapshot.id().as_str())
                    .expect("checkpoint members were collected before inventory construction")
                {
                    if inventory
                        .entries
                        .iter()
                        .any(|entry| entry.path == member.archive_path && !entry.included)
                    {
                        continue;
                    }
                    let written = append_artifact_file(
                        builder,
                        &member.source,
                        &member.archive_path,
                        member.kind,
                    )
                    .await?;
                    set_archive_transport(&mut inventory, &member.archive_path, written)?;
                }
            }
        }
    }
    for (path, archive_name) in cache_files {
        let kind = if archive_name.contains("/manifests/") {
            "image-metadata"
        } else {
            "image-object"
        };
        let written = append_artifact_file(builder, path, archive_name, kind).await?;
        set_archive_transport(&mut inventory, archive_name, written)?;
    }

    let inventory_bytes = serde_json::to_vec(&inventory).map_err(|error| {
        MicrosandboxError::Custom(format!("serialize archive inventory: {error}"))
    })?;
    if inventory_bytes.len() as u64 > MAX_INVENTORY_BYTES {
        return Err(MicrosandboxError::InvalidConfig(
            "archive inventory exceeds the import size limit".into(),
        ));
    }
    append_bytes(builder, "archive.json", &inventory_bytes).await?;
    Ok(())
}

async fn append_bytes<W>(
    builder: &mut Builder<W>,
    name: &str,
    bytes: &[u8],
) -> MicrosandboxResult<()>
where
    W: tokio::io::AsyncWrite + Unpin + Send,
{
    let mut header = Header::new_gnu();
    header.set_path(name)?;
    header.set_mode(0o644);
    header.set_size(bytes.len() as u64);
    header.set_cksum();
    builder.append_data(&mut header, name, bytes).await?;
    Ok(())
}

async fn normalize_imported_descriptor(snapshot: &Snapshot) -> MicrosandboxResult<()> {
    let path = snapshot.path().join(DESCRIPTOR_FILENAME);
    let canonical = snapshot
        .manifest()
        .to_canonical_bytes()
        .map_err(|error| MicrosandboxError::SnapshotIntegrity(error.to_string()))?;
    if tokio::fs::read(&path).await? == canonical {
        return Ok(());
    }
    if let SnapshotState::File(file) = &snapshot.manifest().state {
        for layer in &file.layers {
            let source = snapshot.layer_path(layer);
            let destination = snapshot.path().join(file.layer_path(layer));
            if source != destination {
                tokio::fs::create_dir_all(destination.parent().expect("layer has parent")).await?;
                tokio::fs::rename(source, destination).await?;
            }
        }
    }
    tokio::fs::write(&path, canonical).await?;
    // Windows requires write access for FlushFileBuffers after normalization.
    tokio::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .await?
        .sync_all()
        .await?;
    Ok(())
}

async fn build_archive_inventory(
    snapshots: &[Snapshot],
    cache_files: &[(PathBuf, String)],
    head: &Snapshot,
    _opts: &SaveOpts,
    checkpoint_members: &HashMap<String, Vec<CheckpointArchiveMember>>,
) -> MicrosandboxResult<ArchiveInventory> {
    let mut snapshot_members = Vec::with_capacity(snapshots.len());
    let mut entries = Vec::new();
    let mut file_payloads: HashMap<String, (usize, PathBuf)> = HashMap::new();
    let mut file_fingerprints = HashMap::new();
    for snapshot in snapshots {
        let snapshot_id = snapshot.id().as_str();
        let descriptor_path = format!("snapshots/{snapshot_id}/{DESCRIPTOR_FILENAME}");
        let descriptor_size = snapshot.manifest().to_canonical_bytes()?.len() as u64;
        require_json_safe_size(descriptor_size, &descriptor_path)?;
        snapshot_members.push(ArchiveSnapshot {
            snapshot_id: snapshot_id.to_string(),
            descriptor_path: descriptor_path.clone(),
            descriptor_digest: snapshot.digest().to_string(),
        });
        entries.push(ArchiveEntry {
            path: descriptor_path,
            owner_snapshot: Some(snapshot_id.to_string()),
            kind: "snapshot-descriptor".into(),
            included: true,
            encoded_size: descriptor_size,
            apparent_size: descriptor_size,
            sparse_ranges: Vec::new(),
            integrity: Some(UpperIntegrity::Sha256 {
                digest: snapshot.digest().to_string(),
            }),
            transport_integrity: None,
        });

        if !snapshot.labels().is_empty() {
            let metadata_path = format!(
                "snapshots/{snapshot_id}/{}",
                super::metadata::METADATA_FILENAME
            );
            let metadata_bytes = super::metadata::encode(snapshot.labels())?;
            let metadata_digest =
                format!("sha256:{}", hex::encode(Sha256::digest(&metadata_bytes)));
            entries.push(ArchiveEntry {
                path: metadata_path,
                owner_snapshot: Some(snapshot_id.to_string()),
                kind: "snapshot-metadata".into(),
                included: true,
                encoded_size: metadata_bytes.len() as u64,
                apparent_size: metadata_bytes.len() as u64,
                sparse_ranges: Vec::new(),
                integrity: Some(UpperIntegrity::Sha256 {
                    digest: metadata_digest,
                }),
                transport_integrity: None,
            });
        }

        match &snapshot.manifest().state {
            SnapshotState::File(file) => {
                for layer in &file.layers {
                    let path = snapshot.layer_path(layer);
                    let archive_path = portable_archive_path(&file.layer_path(layer))?;
                    let encoded_size = archive_encoded_size(&path).await?;
                    require_json_safe_size(encoded_size, &archive_path)?;
                    require_json_safe_size(layer.virtual_size, &archive_path)?;
                    if let Some((index, source)) = file_payloads.get(&archive_path) {
                        let entry = &entries[*index];
                        if entry.apparent_size != layer.virtual_size
                            || entry.integrity != layer.payload.integrity
                            || shared_layer_fingerprint(source, &mut file_fingerprints).await?
                                != shared_layer_fingerprint(&path, &mut file_fingerprints).await?
                        {
                            return Err(MicrosandboxError::SnapshotIntegrity(format!(
                                "conflicting shared snapshot layer: {archive_path}"
                            )));
                        }
                        // Dependency omissions belong to the archive head, even
                        // when its ancestor supplied the identical physical bytes.
                        if snapshot.id() == head.id() {
                            entries[*index].owner_snapshot = Some(snapshot_id.to_string());
                        }
                        continue;
                    }
                    file_payloads.insert(archive_path.clone(), (entries.len(), path));
                    entries.push(ArchiveEntry {
                        path: archive_path,
                        owner_snapshot: Some(snapshot_id.to_string()),
                        kind: "file-payload".into(),
                        included: true,
                        encoded_size,
                        apparent_size: layer.virtual_size,
                        sparse_ranges: Vec::new(),
                        integrity: layer.payload.integrity.clone(),
                        transport_integrity: None,
                    });
                }
                for member in checkpoint_members.get(snapshot_id).into_iter().flatten() {
                    entries.push(ArchiveEntry {
                        path: member.archive_path.clone(),
                        owner_snapshot: Some(snapshot_id.into()),
                        kind: member.kind.into(),
                        included: true,
                        encoded_size: archive_encoded_size(&member.source).await?,
                        apparent_size: member.apparent_size,
                        sparse_ranges: Vec::new(),
                        integrity: None,
                        transport_integrity: None,
                    });
                }
            }
            SnapshotState::Checkpoint(_) => {
                for member in checkpoint_members
                    .get(snapshot_id)
                    .expect("checkpoint members were collected before inventory construction")
                {
                    let encoded_size = archive_encoded_size(&member.source).await?;
                    require_json_safe_size(encoded_size, &member.archive_path)?;
                    require_json_safe_size(member.apparent_size, &member.archive_path)?;
                    entries.push(ArchiveEntry {
                        path: member.archive_path.clone(),
                        owner_snapshot: Some(snapshot_id.to_string()),
                        kind: member.kind.into(),
                        included: true,
                        encoded_size,
                        apparent_size: member.apparent_size,
                        sparse_ranges: Vec::new(),
                        integrity: None,
                        transport_integrity: None,
                    });
                }
            }
        }
    }

    for (path, archive_path) in cache_files {
        let size = tokio::fs::metadata(path).await?.len();
        require_json_safe_size(size, archive_path)?;
        let digest = format!("sha256:{}", hex::encode(file_sha256(path).await?));
        entries.push(ArchiveEntry {
            path: archive_path.clone(),
            owner_snapshot: None,
            kind: if archive_path.contains("/manifests/") {
                "image-metadata".into()
            } else {
                "image-object".into()
            },
            included: true,
            encoded_size: size,
            apparent_size: size,
            sparse_ranges: Vec::new(),
            integrity: Some(UpperIntegrity::Sha256 { digest }),
            transport_integrity: None,
        });
    }

    snapshot_members.sort_by(|left, right| left.snapshot_id.cmp(&right.snapshot_id));
    entries.sort_by(|left, right| left.path.as_bytes().cmp(right.path.as_bytes()));
    // Names are local aliases, not descriptor identity. Carry them as optional
    // archive metadata so importing a group preserves its useful selectors.
    let mut member_names = BTreeMap::new();
    for snapshot in snapshots {
        if let Some(name) = super::group::member_name(snapshot.path())? {
            member_names.insert(snapshot.id().to_string(), name);
        }
    }
    let suggested_name = member_names.get(head.id().as_str()).cloned().or_else(|| {
        head.path()
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| !name.is_empty() && name.len() <= 255)
            .map(str::to_string)
    });
    let mut extensions = BTreeMap::new();
    if !member_names.is_empty() {
        extensions.insert(
            "msb-snapshot-member-names".into(),
            serde_json::to_value(member_names)?,
        );
    }
    let encoded_bytes = entries.iter().map(|entry| entry.encoded_size).sum();
    let apparent_bytes = entries.iter().map(|entry| entry.apparent_size).sum();
    Ok(ArchiveInventory {
        schema: "microsandbox.snapshot-archive/1".into(),
        head: head.id().to_string(),
        suggested_name,
        completeness: "boot-complete".into(),
        members: snapshot_members,
        limits: ArchiveLimits {
            entry_count: entries.len() as u64,
            encoded_bytes,
            apparent_bytes,
        },
        entries,
        extensions,
        requires: archive_requires(head.manifest())?,
    })
}

/// Compare shared source bytes without changing their declared inventory integrity.
async fn shared_layer_fingerprint(
    path: &Path,
    fingerprints: &mut HashMap<PathBuf, UpperIntegrity>,
) -> MicrosandboxResult<UpperIntegrity> {
    if let Some(fingerprint) = fingerprints.get(path) {
        return Ok(fingerprint.clone());
    }
    // Reuse sparse Merkle hashing: equal holes and allocated zeroes have the
    // same identity without scanning every virtual byte on extent-aware filesystems.
    let fingerprint = super::verify::compute_merkle_integrity(path).await?;
    fingerprints.insert(path.to_path_buf(), fingerprint.clone());
    Ok(fingerprint)
}

/// Released SDKs restore archives without checking descriptor `requires`, but they
/// refuse unknown archive requirements, so a non-default clock is lifted to both.
fn archive_requires(
    head: &microsandbox_image::snapshot::Manifest,
) -> MicrosandboxResult<Vec<String>> {
    let mut requires = Vec::with_capacity(2);
    let guest_clock = head
        .guest_clock()
        .map_err(|error| MicrosandboxError::SnapshotIntegrity(error.to_string()))?;
    if !guest_clock.is_sync() {
        requires.push(GUEST_CLOCK_EXTENSION.into());
    }
    requires.push(ARCHIVE_MEMBER_TRANSPORT_ALGORITHM.into());
    Ok(requires)
}

fn collect_checkpoint_archive_members(
    snapshots: &[Snapshot],
    fs_state_limit: usize,
) -> MicrosandboxResult<HashMap<String, Vec<CheckpointArchiveMember>>> {
    let mut collected = HashMap::new();
    for snapshot in snapshots {
        if let SnapshotState::Checkpoint(state) = &snapshot.manifest().state {
            collected.insert(
                snapshot.id().to_string(),
                checkpoint_archive_members(
                    snapshot.id().as_str(),
                    &snapshot.path().join(CHECKPOINT_DIRECTORY),
                    &state.checkpoint_root,
                    snapshot.manifest(),
                    fs_state_limit,
                )?,
            );
        } else {
            collected.insert(
                snapshot.id().to_string(),
                owned::members(
                    snapshot.id().as_str(),
                    snapshot.path(),
                    &snapshot.manifest().owned_volumes()?,
                    false,
                )?,
            );
        }
    }
    Ok(collected)
}

/// Resolve the exact transitive closure named by one checkpoint descriptor.
///
/// The archive writer never sweeps the artifact directory. This allowlist is derived from the
/// validated manifests, keeping runtime journals, temporary files, and unrelated objects out of
/// portable archives.
fn checkpoint_archive_members(
    snapshot_id: &str,
    closure_root: &Path,
    checkpoint_root: &str,
    manifest: &microsandbox_image::snapshot::Manifest,
    fs_state_limit: usize,
) -> MicrosandboxResult<Vec<CheckpointArchiveMember>> {
    let expected = ObjectId::new(checkpoint_root)
        .map_err(|error| MicrosandboxError::SnapshotIntegrity(error.to_string()))?;
    let closure = CheckpointClosure::open_portable(closure_root, Some(&expected), fs_state_limit)
        .map_err(|error| MicrosandboxError::SnapshotIntegrity(error.to_string()))?;
    validate_checkpoint_owned_inventory(manifest, closure.checkpoint())?;
    let prefix = format!("checkpoints/{snapshot_id}");
    let checkpoint_path = closure_root.join("checkpoint.json");
    let mut members = vec![CheckpointArchiveMember {
        apparent_size: std::fs::metadata(&checkpoint_path)?.len(),
        source: checkpoint_path,
        archive_path: format!("{prefix}/checkpoint.json"),
        kind: "checkpoint-root",
    }];

    let checkpoint = closure.checkpoint();
    let mut objects = BTreeSet::from([
        checkpoint.execution_state.clone(),
        checkpoint.memory.clone(),
    ]);
    objects.extend(checkpoint.disks.iter().cloned());
    objects.extend(checkpoint.devices.iter().map(|device| device.state.clone()));
    for extent in &closure.memory().extents {
        if let MemoryExtentContent::Object(content) = &extent.content {
            objects.insert(content.object.clone());
        }
    }
    for object in objects {
        let encoded = object
            .as_str()
            .strip_prefix("sha256:")
            .expect("ObjectId validates its algorithm");
        let source = closure_root
            .join("objects")
            .join("sha256")
            .join(&encoded[..2])
            .join(encoded);
        members.push(CheckpointArchiveMember {
            apparent_size: std::fs::metadata(&source)?.len(),
            source,
            archive_path: format!("{prefix}/objects/sha256/{}/{}", &encoded[..2], encoded),
            kind: "checkpoint-object",
        });
    }
    for disk in closure.disks() {
        for layer in &disk.layers {
            let source = closure.disk_layer_path(layer);
            members.push(CheckpointArchiveMember {
                apparent_size: std::fs::metadata(&source)?.len(),
                source,
                archive_path: format!("{prefix}/layers/{}.{}", layer.layer_id, layer.format),
                kind: "checkpoint-disk-layer",
            });
        }
    }
    members.extend(owned::members(
        snapshot_id,
        closure_root,
        &checkpoint.owned_volumes,
        true,
    )?);
    members.sort_by(|left, right| left.archive_path.cmp(&right.archive_path));
    Ok(members)
}

fn set_archive_transport(
    inventory: &mut ArchiveInventory,
    path: &str,
    written: WrittenArchiveMember,
) -> MicrosandboxResult<()> {
    let entry_index = inventory
        .entries
        .iter()
        .position(|entry| entry.path == path)
        .ok_or_else(|| {
            MicrosandboxError::Custom(format!(
                "archive writer produced an uninventoried member: {path}"
            ))
        })?;
    // The writer is authoritative for the transport representation. A sparse
    // pre-scan can become stale before the source is consumed, and a path that
    // needs a GNU long-name record deliberately falls back to a dense member.
    let old_encoded_size = inventory.entries[entry_index].encoded_size;
    let old_apparent_size = inventory.entries[entry_index].apparent_size;
    let new_encoded_size = written.encoded_size;
    let new_apparent_size = written.apparent_size;
    let encoded_bytes = inventory
        .limits
        .encoded_bytes
        .checked_sub(old_encoded_size)
        .and_then(|remaining| remaining.checked_add(new_encoded_size))
        .ok_or_else(|| {
            MicrosandboxError::Custom("archive encoded size limit invariant failed".into())
        })?;
    let apparent_bytes = inventory
        .limits
        .apparent_bytes
        .checked_sub(old_apparent_size)
        .and_then(|remaining| remaining.checked_add(new_apparent_size))
        .ok_or_else(|| {
            MicrosandboxError::Custom("archive apparent size limit invariant failed".into())
        })?;

    // Commit the member and aggregate replacements together only after every checked calculation
    // succeeds, so an invalid precomputed inventory cannot leave a partially updated descriptor.
    let entry = &mut inventory.entries[entry_index];
    entry.encoded_size = new_encoded_size;
    entry.apparent_size = new_apparent_size;
    entry.sparse_ranges = written.sparse_ranges;
    entry.transport_integrity = Some(written.transport_integrity);
    inventory.limits.encoded_bytes = encoded_bytes;
    inventory.limits.apparent_bytes = apparent_bytes;
    Ok(())
}

/// Construct the stable member hash prefix. Length-prefixing text and binding
/// both sizes plus the exact sparse map keeps unlike archive records from
/// sharing a byte representation.
fn archive_transport_hasher(
    kind: &str,
    path: &str,
    encoded_size: u64,
    apparent_size: u64,
    sparse_ranges: &[(u64, u64)],
) -> blake3::Hasher {
    let mut hasher = blake3::Hasher::new();
    hasher.update(ARCHIVE_MEMBER_TRANSPORT_DOMAIN);
    update_transport_text(&mut hasher, kind);
    update_transport_text(&mut hasher, path);
    hasher.update(&encoded_size.to_le_bytes());
    hasher.update(&apparent_size.to_le_bytes());
    hasher.update(&(sparse_ranges.len() as u64).to_le_bytes());
    for (offset, len) in sparse_ranges {
        hasher.update(&offset.to_le_bytes());
        hasher.update(&len.to_le_bytes());
    }
    hasher
}

fn update_transport_text(hasher: &mut blake3::Hasher, value: &str) {
    hasher.update(&(value.len() as u64).to_le_bytes());
    hasher.update(value.as_bytes());
}

fn finish_archive_transport(hasher: blake3::Hasher) -> ArchiveTransportIntegrity {
    ArchiveTransportIntegrity {
        algorithm: ARCHIVE_MEMBER_TRANSPORT_ALGORITHM.into(),
        digest: format!("blake3:{}", hasher.finalize().to_hex()),
    }
}

async fn archive_encoded_size(path: &Path) -> MicrosandboxResult<u64> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let metadata = std::fs::metadata(&path)?;
        let encoded = ExtentMap::scan(&path)?
            .as_ref()
            .and_then(tar_sparse_map)
            .map(|map| map.archived)
            .unwrap_or(metadata.len());
        Ok::<_, std::io::Error>(encoded)
    })
    .await
    .map_err(|error| MicrosandboxError::Custom(format!("archive size task: {error}")))?
    .map_err(Into::into)
}

fn require_json_safe_size(size: u64, path: &str) -> MicrosandboxResult<()> {
    if size > MAX_JSON_SAFE_INTEGER {
        return Err(MicrosandboxError::Custom(format!(
            "archive entry size exceeds JSON safe integer at {path}"
        )));
    }
    Ok(())
}

fn archive_temp_path(out: &Path) -> MicrosandboxResult<PathBuf> {
    let name = out
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| MicrosandboxError::Custom("archive path has no UTF-8 filename".into()))?;
    Ok(out.with_file_name(format!(
        ".{name}.tmp.{}.{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
    )))
}

/// Append one file, as an old-GNU sparse entry when it has holes so
/// only allocated extents are read, dense otherwise.
async fn append_artifact_file<W>(
    builder: &mut Builder<W>,
    path: &Path,
    name: &str,
    kind: &str,
) -> MicrosandboxResult<WrittenArchiveMember>
where
    W: tokio::io::AsyncWrite + Unpin + Send,
{
    append_artifact_file_with_prefix(builder, path, name, kind, &[]).await
}

async fn append_artifact_file_with_prefix<W>(
    builder: &mut Builder<W>,
    path: &Path,
    name: &str,
    kind: &str,
    prefix: &[u8],
) -> MicrosandboxResult<WrittenArchiveMember>
where
    W: tokio::io::AsyncWrite + Unpin + Send,
{
    use tokio::io::AsyncSeekExt;
    if let Some(integrity) = try_append_sparse(builder, path, name, kind, prefix).await? {
        return Ok(integrity);
    }

    let metadata = tokio::fs::metadata(path).await?;
    if !metadata.is_file() {
        return Err(MicrosandboxError::Custom(format!(
            "archive source is not a regular file: {}",
            path.display()
        )));
    }
    let size = metadata.len();
    let mut header = Header::new_gnu();
    header.set_metadata_in_mode(&metadata, HeaderMode::Complete);
    header.set_size(size);
    header.set_cksum();

    let mut file = tokio::fs::File::open(path).await?;
    file.seek(std::io::SeekFrom::Start(prefix.len() as u64))
        .await?;
    let mut source = TransportHashingReader {
        inner: std::io::Cursor::new(prefix).chain(file),
        hasher: archive_transport_hasher(kind, name, size, size, &[]),
        bytes_read: 0,
    };
    builder.append_data(&mut header, name, &mut source).await?;
    if source.bytes_read != size {
        return Err(MicrosandboxError::Custom(format!(
            "archive source changed while reading {name}: expected {size} bytes, read {}",
            source.bytes_read
        )));
    }
    Ok(WrittenArchiveMember {
        encoded_size: size,
        apparent_size: size,
        transport_integrity: finish_archive_transport(source.hasher),
        sparse_ranges: Vec::new(),
    })
}

/// Append `path` as an old-GNU sparse entry if it has holes. Returns `false` without writing anything when the file is better served by the dense path (no holes, empty, extents
/// not enumerable on this filesystem, or a name too long for the fixed GNU header path field).
async fn try_append_sparse<W>(
    builder: &mut Builder<W>,
    path: &Path,
    name: &str,
    kind: &str,
    prefix: &[u8],
) -> MicrosandboxResult<Option<WrittenArchiveMember>>
where
    W: tokio::io::AsyncWrite + Unpin + Send,
{
    use tokio::io::{AsyncSeekExt, AsyncWriteExt};
    use tokio_tar::GnuExtSparseHeader;

    let meta = tokio::fs::metadata(path).await?;
    if !meta.is_file() {
        return Ok(None);
    }
    let mut map = {
        let path = path.to_path_buf();
        tokio::task::spawn_blocking(move || ExtentMap::scan(&path))
            .await
            .map_err(|e| MicrosandboxError::Custom(format!("snapshot export scan task: {e}")))??
    };
    if !prefix.is_empty()
        && let Some(map) = &mut map
    {
        // Include every rewritten header byte even if the source allocation map has holes.
        let mut end = prefix.len() as u64;
        let mut consumed = 0;
        for &(offset, length) in &map.extents {
            if offset > end {
                break;
            }
            end = end.max(offset + length);
            consumed += 1;
        }
        map.extents.splice(..consumed, [(0, end)]);
    }
    let Some(map) = map.as_ref().and_then(tar_sparse_map) else {
        return Ok(None);
    };

    let mut header = Header::new_gnu();
    header.set_metadata_in_mode(&meta, HeaderMode::Complete);
    if header.set_path(name).is_err() {
        // GNU long-name records apply to sparse members too. Canonical qcow2
        // checkpoint paths exceed the fixed name field by one byte.
        let mut long = Header::new_gnu();
        // set_path normalizes away the leading dots; use the exact GNU
        // marker emitted by the existing dense writer and accepted by readers.
        long.as_gnu_mut().expect("GNU header").name[..13].copy_from_slice(b"././@LongLink");
        long.set_entry_type(EntryType::GNULongName);
        long.set_mode(0o644);
        long.set_size(name.len() as u64 + 1);
        long.set_cksum();
        let dst = builder.get_mut();
        dst.write_all(long.as_bytes()).await?;
        dst.write_all(name.as_bytes()).await?;
        dst.write_all(&[0]).await?;
        let padding = tar_pad(name.len() as u64 + 1) as usize;
        dst.write_all(&[0u8; TAR_BLOCK as usize][..padding]).await?;
        header.set_path("sparse-member")?;
    }
    header.set_entry_type(EntryType::GNUSparse);
    header.set_size(map.archived);
    let entries = map.entries();
    {
        let gnu = header
            .as_gnu_mut()
            .expect("Header::new_gnu produces a GNU header");
        write_tar_numeric(&mut gnu.realsize, map.len);
        for (slot, (offset, numbytes)) in gnu.sparse.iter_mut().zip(entries.iter()) {
            write_tar_numeric(&mut slot.offset, *offset);
            write_tar_numeric(&mut slot.numbytes, *numbytes);
        }
        if entries.len() > GNU_HEADER_SPARSE_SLOTS {
            gnu.isextended[0] = 1;
        }
    }
    header.set_cksum();

    // Header, extended sparse blocks, data segments, block padding —
    // all plain 512-byte tar records, written straight to the
    // builder's inner writer between entries.
    let dst = builder.get_mut();
    dst.write_all(header.as_bytes()).await?;

    let mut rest = &entries[entries.len().min(GNU_HEADER_SPARSE_SLOTS)..];
    while !rest.is_empty() {
        let mut ext = GnuExtSparseHeader::new();
        let take = rest.len().min(GNU_EXT_SPARSE_SLOTS);
        for (slot, (offset, numbytes)) in ext.sparse.iter_mut().zip(&rest[..take]) {
            write_tar_numeric(&mut slot.offset, *offset);
            write_tar_numeric(&mut slot.numbytes, *numbytes);
        }
        rest = &rest[take..];
        if !rest.is_empty() {
            ext.isextended[0] = 1;
        }
        dst.write_all(ext.as_bytes()).await?;
    }

    let mut file = tokio::fs::File::open(path).await?;
    let mut written: u64 = 0;
    let mut transport = archive_transport_hasher(kind, name, map.archived, map.len, &entries);
    let mut buffer = vec![0u8; 1024 * 1024];
    for (offset, numbytes) in &map.segments {
        file.seek(std::io::SeekFrom::Start(*offset)).await?;
        let mut remaining = *numbytes;
        while remaining > 0 {
            let wanted = remaining.min(buffer.len() as u64) as usize;
            let read = file.read(&mut buffer[..wanted]).await?;
            if read == 0 {
                return Err(MicrosandboxError::Custom(format!(
                    "archive source truncated during export: extent at {offset} expected {numbytes} bytes"
                )));
            }
            let position = *offset + *numbytes - remaining;
            if position < prefix.len() as u64 {
                let count = read.min(prefix.len() - position as usize);
                buffer[..count]
                    .copy_from_slice(&prefix[position as usize..position as usize + count]);
            }
            transport.update(&buffer[..read]);
            dst.write_all(&buffer[..read]).await?;
            written += read as u64;
            remaining -= read as u64;
        }
    }
    debug_assert_eq!(written, map.archived);

    let pad = (TAR_BLOCK - written % TAR_BLOCK) % TAR_BLOCK;
    if pad > 0 {
        dst.write_all(&[0u8; TAR_BLOCK as usize][..pad as usize])
            .await?;
    }
    Ok(Some(WrittenArchiveMember {
        encoded_size: map.archived,
        apparent_size: map.len,
        transport_integrity: finish_archive_transport(transport),
        sparse_ranges: map
            .entries()
            .into_iter()
            .map(|(offset, length)| [offset, length])
            .collect(),
    }))
}

/// Round an [`ExtentMap`]'s byte extents outward to tar blocks and merge runs that touch: sparse readers require every data run before the last to be a multiple of 512. `None`
/// means "archive it dense" — an empty or hole-free file, where a regular entry is equivalent and stays readable by older importers.
fn tar_sparse_map(map: &ExtentMap) -> Option<SparseMap> {
    let len = map.len;
    if len == 0 {
        return None;
    }

    let mut segments: Vec<(u64, u64)> = Vec::new();
    for (data_start, data_len) in &map.extents {
        let data_end = data_start + data_len;
        let seg_start = data_start - data_start % TAR_BLOCK;
        let seg_end = data_end
            .div_ceil(TAR_BLOCK)
            .saturating_mul(TAR_BLOCK)
            .min(len);
        match segments.last_mut() {
            Some((prev_start, prev_len)) if seg_start <= *prev_start + *prev_len => {
                let prev_end = *prev_start + *prev_len;
                if seg_end > prev_end {
                    *prev_len = seg_end - *prev_start;
                }
            }
            _ => segments.push((seg_start, seg_end - seg_start)),
        }
    }

    if segments.as_slice() == [(0, len)] {
        return None;
    }

    let archived = segments.iter().map(|(_, sz)| sz).sum();
    Some(SparseMap {
        len,
        archived,
        segments,
    })
}

/// Encode `value` into a 12-byte tar numeric field: zero-padded octal
/// with a NUL terminator when it fits (what GNU tar writes), otherwise
/// GNU base-256 (high bit set, big-endian binary).
fn write_tar_numeric(field: &mut [u8; 12], value: u64) {
    const OCTAL_MAX: u64 = 0o77777777777; // 11 octal digits
    if value <= OCTAL_MAX {
        let octal = format!("{value:011o}");
        field[..11].copy_from_slice(octal.as_bytes());
        field[11] = 0;
    } else {
        field.fill(0);
        field[0] = 0x80;
        field[4..].copy_from_slice(&value.to_be_bytes());
    }
}

/// Walk the archive's 512-byte records directly. The grammar is closed — regular files, directories, and old-GNU sparse entries at fixed depths, produced by our own exporter — so
/// a small owned walker replaces `tokio_tar::Archive` and lets sparse entries restore map-driven instead of through the library's opaque unpack.
async fn unpack_archive<R>(
    reader: R,
    snapshots_dir: &Path,
    cache_dir: &Path,
    budget: &mut ImportBudget,
) -> MicrosandboxResult<UnpackedArchive>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut reader = BufReader::with_capacity(256 * 1024, reader);
    let mut manifest_dirs: Vec<PathBuf> = Vec::new();
    let mut observed_files: HashMap<String, ObservedArchiveEntry> = HashMap::new();
    let mut extraction_targets = HashSet::new();
    let mut inventory_path = None;
    while let Some((header, path_in_archive)) = read_entry_header(&mut reader).await? {
        let entry_type = header.entry_type();
        let components = normal_utf8_components(&path_in_archive)?;
        if entry_type == EntryType::Directory {
            validate_archive_directory(&components, &path_in_archive)?;
            let size = header.entry_size()?;
            if size != 0 {
                return Err(MicrosandboxError::Custom(format!(
                    "archive directory has a non-empty body: {}",
                    path_in_archive.display()
                )));
            }
            skip_entry_data(&mut reader, size).await?;
            continue;
        }
        let (target, descriptor, inventory) =
            archive_entry_target(&components, &path_in_archive, snapshots_dir, cache_dir)?;

        let metadata_limit =
            inspect::metadata_limit(&path_in_archive).or_else(|| match components.as_slice() {
                ["snapshots", _, name] if *name == super::metadata::METADATA_FILENAME => {
                    Some(super::metadata::MAX_METADATA_BYTES)
                }
                _ => None,
            });
        // Read the logical size once: sparse bodies may be much smaller.
        budget.charge_entry(header.size()?, metadata_limit)?;

        // Tar member names are portable paths. Re-encode their parsed components
        // instead of displaying a native Path, which would put `\\` into the
        // inventory key on Windows.
        let archive_path = portable_archive_path(&path_in_archive)?;
        if observed_files.contains_key(&archive_path) {
            return Err(MicrosandboxError::Custom(format!(
                "archive contains duplicate entry: {archive_path}"
            )));
        }
        if !extraction_targets.insert(target.clone()) {
            return Err(MicrosandboxError::Custom(format!(
                "archive entries map to the same extraction target: {archive_path}"
            )));
        }

        if let Some(parent) = target.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }

        let entry_size = header.entry_size()?;
        let kind = archive_member_kind(&components);
        if kind == "owned-directory-payload" && components.last() == Some(&"directory.bin") {
            // The descriptor represents empty directories too; there may be no files/ tar
            // member from which to infer the generation's required payload container.
            tokio::fs::create_dir_all(target.parent().expect("validated owned path").join("files"))
                .await?;
        }
        let observation = match entry_type {
            EntryType::Directory => unreachable!("directories were handled above"),
            EntryType::GNUSparse => {
                let integrity = unpack_sparse_entry(
                    &mut reader,
                    &header,
                    entry_size,
                    &target,
                    kind,
                    &archive_path,
                )
                .await?;
                apply_entry_mode(&header, &target).await?;
                integrity
            }
            // Regular / Continuous — the only other types validation lets through.
            _ => {
                let integrity =
                    unpack_dense_entry(&mut reader, entry_size, &target, kind, &archive_path)
                        .await?;
                apply_entry_mode(&header, &target).await?;
                integrity
            }
        };
        let apparent_size = tokio::fs::metadata(&target).await?.len();
        observed_files.insert(
            archive_path,
            ObservedArchiveEntry {
                encoded_size: entry_size,
                apparent_size,
                sparse_ranges: observation.sparse_ranges,
                transport_integrity: observation.transport_integrity,
            },
        );

        if descriptor && let Some(parent) = target.parent() {
            manifest_dirs.push(parent.to_path_buf());
        }
        if inventory {
            inventory_path = Some(target);
        }
    }

    let inventory = if let Some(path) = inventory_path {
        let inventory = Box::pin(validate_archive_inventory(
            &path,
            &observed_files,
            snapshots_dir,
            cache_dir,
        ))
        .await?;
        tokio::fs::remove_file(path).await?;
        inventory
    } else {
        None
    };
    Ok(UnpackedArchive {
        manifest_dirs,
        head: inventory.as_ref().map(|inventory| inventory.head.clone()),
        inventory,
    })
}

fn archive_entry_target(
    components: &[&str],
    path: &Path,
    snapshots_dir: &Path,
    cache_dir: &Path,
) -> MicrosandboxResult<(PathBuf, bool, bool)> {
    Ok(match components {
        components if owned::archive_target(components, snapshots_dir).is_some() => (
            owned::archive_target(components, snapshots_dir).expect("validated owned member"),
            false,
            false,
        ),
        ["archive.json"] => (snapshots_dir.join(".archive.json"), false, true),
        ["snapshots", snapshot_id, name]
            if microsandbox_image::snapshot::SnapshotId::new(*snapshot_id).is_ok()
                && *name == DESCRIPTOR_FILENAME =>
        {
            (snapshots_dir.join(snapshot_id).join(name), true, false)
        }
        ["snapshots", snapshot_id, name]
            if microsandbox_image::snapshot::SnapshotId::new(*snapshot_id).is_ok()
                && *name == super::metadata::METADATA_FILENAME =>
        {
            (snapshots_dir.join(snapshot_id).join(name), false, false)
        }
        ["layers", name] if valid_archive_layer_filename(name) => (
            snapshots_dir.join(".archive-layers").join(name),
            false,
            false,
        ),
        ["checkpoints", snapshot_id, "checkpoint.json"]
            if microsandbox_image::snapshot::SnapshotId::new(*snapshot_id).is_ok() =>
        {
            (
                snapshots_dir
                    .join(snapshot_id)
                    .join(CHECKPOINT_DIRECTORY)
                    .join("checkpoint.json"),
                false,
                false,
            )
        }
        [
            "checkpoints",
            snapshot_id,
            "objects",
            "sha256",
            shard,
            object,
        ] if microsandbox_image::snapshot::SnapshotId::new(*snapshot_id).is_ok()
            && valid_checkpoint_object_path(shard, object) =>
        {
            (
                snapshots_dir
                    .join(snapshot_id)
                    .join(CHECKPOINT_DIRECTORY)
                    .join("objects")
                    .join("sha256")
                    .join(shard)
                    .join(object),
                false,
                false,
            )
        }
        ["checkpoints", snapshot_id, "layers", name]
            if microsandbox_image::snapshot::SnapshotId::new(*snapshot_id).is_ok()
                && valid_checkpoint_layer_filename(name) =>
        {
            (
                snapshots_dir
                    .join(snapshot_id)
                    .join(CHECKPOINT_DIRECTORY)
                    .join("layers")
                    .join(name),
                false,
                false,
            )
        }
        ["snapshots", digest, name]
            if valid_archive_digest_hex(digest) && *name == DESCRIPTOR_FILENAME =>
        {
            (snapshots_dir.join(digest).join(name), true, false)
        }
        ["files", digest, name]
            if valid_archive_digest_hex(digest) && valid_archive_filename(name) =>
        {
            (snapshots_dir.join(digest).join(name), false, false)
        }
        ["images", kind, name]
            if is_supported_cache_file(kind, name) && valid_archive_filename(name) =>
        {
            (cache_dir.join(kind).join(name), false, false)
        }
        ["cache", kind, name] if is_supported_cache_file(kind, name) => {
            (cache_dir.join(kind).join(name), false, false)
        }
        [prefix, name]
            if valid_legacy_prefix(prefix)
                && matches!(*name, V066_DESCRIPTOR_FILENAME | "upper.ext4") =>
        {
            (
                snapshots_dir.join(prefix).join(name),
                *name == V066_DESCRIPTOR_FILENAME,
                false,
            )
        }
        _ => {
            return Err(MicrosandboxError::Custom(format!(
                "archive contains unsupported path: {}",
                path.display()
            )));
        }
    })
}

/// Read one validated member header, including GNU long names and end markers.
async fn read_entry_header<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> MicrosandboxResult<Option<(Header, PathBuf)>> {
    let mut pending_long_name: Option<PathBuf> = None;
    let mut block = [0u8; TAR_BLOCK as usize];

    loop {
        if !read_record(reader, &mut block).await? {
            if pending_long_name.is_some() {
                return Err(MicrosandboxError::Custom(
                    "archive ended after a GNU long-name record".into(),
                ));
            }

            // Clean EOF without the two-zero-record terminator; accept,
            // matching the previous reader's tolerance.
            return Ok(None);
        }

        if block.iter().all(|&b| b == 0) {
            if pending_long_name.is_some() {
                return Err(MicrosandboxError::Custom(
                    "archive ended after a GNU long-name record".into(),
                ));
            }

            // End-of-archive marker. Tolerate EOF right after; anything
            // non-zero next means the stream is corrupt.
            if read_record(reader, &mut block).await? && !block.iter().all(|&b| b == 0) {
                return Err(MicrosandboxError::Custom(
                    "archive contains a lone zero record inside the entry stream".into(),
                ));
            }

            return Ok(None);
        }

        let mut header = Header::new_old();
        header.as_mut_bytes().copy_from_slice(&block);
        verify_header_checksum(&header)?;

        let entry_type = header.entry_type();
        let header_path = header.path()?.into_owned();
        if entry_type == EntryType::GNULongName {
            if pending_long_name.is_some() || header_path != Path::new("././@LongLink") {
                return Err(MicrosandboxError::Custom(
                    "archive contains an invalid GNU long-name record".into(),
                ));
            }

            let size = header.entry_size()?;
            if size == 0 || size > 16 * 1024 {
                return Err(MicrosandboxError::Custom(
                    "archive GNU long name exceeds the size limit".into(),
                ));
            }

            let size = usize::try_from(size).map_err(|_| {
                MicrosandboxError::Custom("archive GNU long name exceeds host limits".into())
            })?;
            let mut encoded = vec![0u8; size];
            reader.read_exact(&mut encoded).await?;
            discard_exact(reader, tar_pad(size as u64)).await?;
            if encoded.last() != Some(&0) || encoded[..encoded.len() - 1].contains(&0) {
                return Err(MicrosandboxError::Custom(
                    "archive GNU long name is not a single NUL-terminated path".into(),
                ));
            }

            encoded.pop();
            let name = String::from_utf8(encoded).map_err(|_| {
                MicrosandboxError::Custom("archive GNU long name is not UTF-8".into())
            })?;
            pending_long_name = Some(PathBuf::from(name));
            continue;
        }

        let path_in_archive = pending_long_name.take().unwrap_or(header_path);

        // Reject suspicious paths (path traversal, absolute).
        if path_in_archive.is_absolute()
            || path_in_archive
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(MicrosandboxError::Custom(format!(
                "archive contains unsafe path: {}",
                path_in_archive.display()
            )));
        }
        validate_archive_entry_type(entry_type, &path_in_archive)?;

        return Ok(Some((header, path_in_archive)));
    }
}

/// Read one 512-byte tar record. `Ok(false)` on clean EOF at a record boundary; a partial record is corruption.
async fn read_record<R>(
    reader: &mut R,
    block: &mut [u8; TAR_BLOCK as usize],
) -> MicrosandboxResult<bool>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut filled = 0usize;
    while filled < block.len() {
        let n = reader.read(&mut block[filled..]).await?;
        if n == 0 {
            if filled == 0 {
                return Ok(false);
            }
            return Err(MicrosandboxError::Custom(
                "archive truncated mid-record".into(),
            ));
        }
        filled += n;
    }
    Ok(true)
}

/// Verify a header's recorded checksum: sum of the record's bytes with the checksum field itself read as spaces. Accept both the unsigned sum (what everything modern writes,
/// including our exporter) and the legacy signed-byte sum some historic implementations produced.
fn verify_header_checksum(header: &Header) -> MicrosandboxResult<()> {
    let bytes = header.as_bytes();
    let recorded = header.cksum().map_err(|e| {
        MicrosandboxError::Custom(format!("archive header checksum unreadable: {e}"))
    })?;

    let mut unsigned: u64 = 0;
    let mut signed: i64 = 0;
    for (i, byte) in bytes.iter().enumerate() {
        let value = if (148..156).contains(&i) { b' ' } else { *byte };
        unsigned += value as u64;
        signed += (value as i8) as i64;
    }
    if recorded as u64 == unsigned || recorded as i64 == signed {
        Ok(())
    } else {
        Err(MicrosandboxError::Custom(
            "archive header checksum mismatch".into(),
        ))
    }
}

/// Discard an entry's data plus its block padding.
async fn skip_entry_data<R>(reader: &mut R, size: u64) -> MicrosandboxResult<()>
where
    R: tokio::io::AsyncRead + Unpin,
{
    discard_exact(reader, size + tar_pad(size)).await
}

/// Discard exactly `count` bytes from the stream.
async fn discard_exact<R>(reader: &mut R, count: u64) -> MicrosandboxResult<()>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let discarded =
        tokio::io::copy(&mut (&mut *reader).take(count), &mut tokio::io::sink()).await?;
    if discarded != count {
        return Err(MicrosandboxError::Custom(
            "archive truncated mid-entry".into(),
        ));
    }
    Ok(())
}

/// Bytes of zero padding that follow `size` bytes of entry data.
fn tar_pad(size: u64) -> u64 {
    (TAR_BLOCK - size % TAR_BLOCK) % TAR_BLOCK
}

/// Amortize async filesystem dispatch while preserving the caller's bounded
/// reader and transport hashing. Reuse the same buffer across sparse extents.
async fn copy_archive_payload<R, W>(
    reader: &mut R,
    writer: &mut W,
    buffer: &mut [u8],
) -> std::io::Result<u64>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    let mut copied = 0;
    loop {
        let read = reader.read(buffer).await?;
        if read == 0 {
            return Ok(copied);
        }
        writer.write_all(&buffer[..read]).await?;
        copied += read as u64;
    }
}

/// Stream a dense entry's bytes into `target`.
async fn unpack_dense_entry<R>(
    reader: &mut R,
    size: u64,
    target: &Path,
    kind: &str,
    archive_path: &str,
) -> MicrosandboxResult<WrittenArchiveMember>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncWriteExt;

    // Lexically distinct archive paths can alias on case-insensitive filesystems.
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(target)
        .await?;
    let mut source = TransportHashingReader {
        inner: (&mut *reader).take(size),
        hasher: archive_transport_hasher(kind, archive_path, size, size, &[]),
        bytes_read: 0,
    };
    let mut buffer = vec![0u8; 1024 * 1024];
    let copied = copy_archive_payload(&mut source, &mut file, &mut buffer).await?;
    if copied != size {
        return Err(MicrosandboxError::Custom(
            "archive truncated mid-entry".into(),
        ));
    }
    file.flush().await?;
    let TransportHashingReader { hasher, .. } = source;
    discard_exact(reader, tar_pad(size)).await?;
    Ok(WrittenArchiveMember {
        encoded_size: size,
        apparent_size: size,
        transport_integrity: finish_archive_transport(hasher),
        sparse_ranges: Vec::new(),
    })
}

/// Restore an old-GNU sparse entry map-driven: parse the sparse map (inline slots plus chained extended records), enforce its invariants, then copy each data run straight off the
/// wire to its logical offset. Hole bytes are never in the stream and never written; [`extent::mark_sparse`] / [`extent::punch_hole_aligned`] keep them unallocated on filesystems
/// that need telling.
async fn unpack_sparse_entry<R>(
    reader: &mut R,
    header: &Header,
    archived: u64,
    target: &Path,
    kind: &str,
    archive_path: &str,
) -> MicrosandboxResult<WrittenArchiveMember>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::{AsyncSeekExt, AsyncWriteExt};

    let SparseMap {
        len: realsize,
        segments: map,
        ..
    } = SparseMap::read(reader, header, archived).await?;

    let std_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(target)?;
    // Allocation-only optimizations: content is correct without them,
    // so a filesystem that rejects either just loads dense.
    let _ = extent::mark_sparse(&std_file);
    std_file.set_len(realsize)?;
    let mut file = tokio::fs::File::from_std(std_file);
    let mut transport = archive_transport_hasher(kind, archive_path, archived, realsize, &map);
    let mut buffer = vec![0u8; 1024 * 1024];

    for (offset, numbytes) in &map {
        if *numbytes == 0 {
            continue;
        }
        file.seek(std::io::SeekFrom::Start(*offset)).await?;
        let mut source = TransportHashingReader {
            inner: (&mut *reader).take(*numbytes),
            hasher: transport,
            bytes_read: 0,
        };
        let copied = copy_archive_payload(&mut source, &mut file, &mut buffer).await?;
        transport = source.hasher;
        if copied != *numbytes {
            return Err(MicrosandboxError::Custom(
                "archive truncated mid-entry".into(),
            ));
        }
    }
    file.flush().await?;
    discard_exact(reader, tar_pad(archived)).await?;

    // APFS keeps nothing sparse on its own — punch the holes the map
    // describes. No-op on other platforms.
    if cfg!(target_os = "macos") {
        let std_file = file.into_std().await;
        let mut prev_end: u64 = 0;
        for (offset, numbytes) in &map {
            if *numbytes == 0 {
                continue;
            }
            if *offset > prev_end {
                let _ = extent::punch_hole_aligned(&std_file, prev_end, offset - prev_end);
            }
            prev_end = offset + numbytes;
        }
        if realsize > prev_end {
            let _ = extent::punch_hole_aligned(&std_file, prev_end, realsize - prev_end);
        }
    }

    Ok(WrittenArchiveMember {
        encoded_size: archived,
        apparent_size: realsize,
        transport_integrity: finish_archive_transport(transport),
        sparse_ranges: map
            .into_iter()
            .map(|(offset, length)| [offset, length])
            .collect(),
    })
}

/// Apply the entry's recorded permission bits to the restored file.
async fn apply_entry_mode(header: &Header, target: &Path) -> MicrosandboxResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = header.mode().map_err(|e| {
            MicrosandboxError::Custom(format!("archive header mode unreadable: {e}"))
        })?;
        tokio::fs::set_permissions(target, std::fs::Permissions::from_mode(mode & 0o7777)).await?;
    }
    #[cfg(not(unix))]
    {
        let _ = (header, target);
    }
    Ok(())
}

fn validate_archive_entry_type(entry_type: EntryType, path: &Path) -> MicrosandboxResult<()> {
    match entry_type {
        EntryType::Regular
        | EntryType::Continuous
        | EntryType::GNUSparse
        | EntryType::Directory => Ok(()),
        _ => Err(MicrosandboxError::Custom(format!(
            "archive contains unsupported entry type at {}",
            path.display()
        ))),
    }
}

fn validate_archive_directory(components: &[&str], path: &Path) -> MicrosandboxResult<()> {
    if owned::valid_directory(components) {
        return Ok(());
    }
    let valid = match components {
        ["snapshots" | "layers" | "files" | "images" | "cache" | "checkpoints"] => true,
        ["snapshots", snapshot_id] => {
            microsandbox_image::snapshot::SnapshotId::new(*snapshot_id).is_ok()
                || valid_archive_digest_hex(snapshot_id)
        }
        ["files", digest] => valid_archive_digest_hex(digest),
        ["checkpoints", snapshot_id]
        | ["checkpoints", snapshot_id, "objects"]
        | ["checkpoints", snapshot_id, "objects", "sha256"]
        | ["checkpoints", snapshot_id, "layers"] => {
            microsandbox_image::snapshot::SnapshotId::new(*snapshot_id).is_ok()
        }
        ["checkpoints", snapshot_id, "objects", "sha256", shard] => {
            microsandbox_image::snapshot::SnapshotId::new(*snapshot_id).is_ok()
                && shard.len() == 2
                && shard
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        }
        ["images" | "cache", kind] => is_supported_cache_dir(kind),
        [prefix] => valid_legacy_prefix(prefix),
        _ => false,
    };
    if !valid {
        return Err(MicrosandboxError::Custom(format!(
            "archive contains unsupported directory: {}",
            path.display()
        )));
    }
    Ok(())
}

fn archive_member_kind(components: &[&str]) -> &'static str {
    match components {
        ["snapshots" | "checkpoints", _, "owned", _, "directory.bin"]
        | ["snapshots" | "checkpoints", _, "owned", _, "files", _] => "owned-directory-payload",
        ["snapshots", _, "layers", _] => "owned-disk-layer",
        ["archive.json"] => "archive-inventory",
        ["snapshots", _, name] if *name == super::metadata::METADATA_FILENAME => {
            "snapshot-metadata"
        }
        ["snapshots", _, _] => "snapshot-descriptor",
        ["layers", _] => "file-payload",
        ["files", _, _] => "file-payload",
        ["checkpoints", _, "checkpoint.json"] => "checkpoint-root",
        ["checkpoints", _, "objects", "sha256", _, _] => "checkpoint-object",
        ["checkpoints", _, "layers", _] => "checkpoint-disk-layer",
        ["images" | "cache", "manifests", _] => "image-metadata",
        ["images" | "cache", _, _] => "image-object",
        [_, V066_DESCRIPTOR_FILENAME] => "legacy-snapshot-descriptor",
        [_, "upper.ext4"] => "legacy-file-payload",
        _ => "unknown",
    }
}

fn valid_archive_digest_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_legacy_prefix(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && value != "archive.json"
        && value != "snapshots"
        && value != "layers"
        && value != "files"
        && value != "images"
        && value != "cache"
        && value != "checkpoints"
}

fn valid_archive_filename(value: &str) -> bool {
    !value.is_empty() && value.len() <= 255 && value != "." && value != ".."
}

fn valid_archive_layer_filename(value: &str) -> bool {
    let Some((id, extension)) = value.rsplit_once('.') else {
        return false;
    };
    microsandbox_image::snapshot::DiskLayerId::new(id).is_ok()
        && matches!(extension, "raw" | "qcow2")
}

fn valid_checkpoint_object_path(shard: &str, object: &str) -> bool {
    valid_archive_digest_hex(object) && shard == &object[..2]
}

fn valid_checkpoint_layer_filename(value: &str) -> bool {
    let Some((identity, format)) = value.rsplit_once('.') else {
        return false;
    };
    !identity.is_empty()
        && identity.len() <= 128
        && identity
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        && matches!(format, "raw" | "qcow2")
}

fn deserialize_required_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

async fn validate_archive_inventory(
    path: &Path,
    observed: &HashMap<String, ObservedArchiveEntry>,
    snapshots_dir: &Path,
    cache_dir: &Path,
) -> MicrosandboxResult<Option<ArchiveInventory>> {
    let metadata = tokio::fs::metadata(path).await?;
    if metadata.len() > MAX_INVENTORY_BYTES {
        return Err(MicrosandboxError::Custom(
            "archive inventory exceeds the size limit".into(),
        ));
    }
    let bytes = tokio::fs::read(path).await?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|error| {
        MicrosandboxError::Custom(format!("archive inventory parse failed: {error}"))
    })?;
    if value.get("schema").and_then(serde_json::Value::as_u64) == Some(1) {
        let inventory: ReleasedArchiveInventory =
            serde_json::from_value(value).map_err(|error| {
                MicrosandboxError::Custom(format!(
                    "released archive inventory parse failed: {error}"
                ))
            })?;
        validate_released_archive_inventory(&bytes, &inventory, observed, snapshots_dir, cache_dir)
            .await?;
        return Ok(None);
    }
    let inventory: ArchiveInventory = serde_json::from_value(value).map_err(|error| {
        MicrosandboxError::Custom(format!("archive inventory parse failed: {error}"))
    })?;
    let canonical = serde_json::to_vec(&inventory).map_err(|error| {
        MicrosandboxError::Custom(format!("archive inventory serialize failed: {error}"))
    })?;
    if canonical != bytes {
        return Err(MicrosandboxError::Custom(
            "archive inventory is not canonical".into(),
        ));
    }
    inventory.validate_metadata()?;
    let requires_transport = inventory
        .requires
        .iter()
        .any(|requirement| requirement == ARCHIVE_MEMBER_TRANSPORT_ALGORITHM);
    if inventory
        .suggested_name
        .as_deref()
        .is_some_and(|name| name.is_empty() || name.len() > 255 || name.contains(['/', '\\']))
    {
        return Err(MicrosandboxError::Custom(
            "archive suggested_name is invalid".into(),
        ));
    }

    let mut prior_snapshot = None;
    let mut snapshot_map = HashMap::new();
    let mut descriptor_digests = HashMap::new();
    for snapshot in &inventory.members {
        microsandbox_image::snapshot::SnapshotId::new(&snapshot.snapshot_id)
            .map_err(|error| MicrosandboxError::Custom(error.to_string()))?;
        validate_sha256(&snapshot.descriptor_digest, "archive descriptor_digest")?;
        if prior_snapshot.is_some_and(|prior: &String| prior >= &snapshot.snapshot_id) {
            return Err(MicrosandboxError::Custom(
                "archive snapshots are not strictly sorted".into(),
            ));
        }
        let expected = format!("snapshots/{}/{DESCRIPTOR_FILENAME}", snapshot.snapshot_id);
        if snapshot.descriptor_path != expected {
            return Err(MicrosandboxError::Custom(format!(
                "archive snapshot descriptor path mismatch for {}",
                snapshot.snapshot_id
            )));
        }
        snapshot_map.insert(
            snapshot.snapshot_id.clone(),
            snapshot.descriptor_path.clone(),
        );
        descriptor_digests.insert(
            snapshot.snapshot_id.clone(),
            snapshot.descriptor_digest.clone(),
        );
        prior_snapshot = Some(&snapshot.snapshot_id);
    }
    if !snapshot_map.contains_key(&inventory.head) {
        return Err(MicrosandboxError::Custom(
            "archive head is not exactly one listed snapshot".into(),
        ));
    }

    let mut expected_paths = HashSet::new();
    let mut descriptor_entries = HashMap::new();
    let mut prior_path: Option<&str> = None;
    for entry in &inventory.entries {
        if prior_path.is_some_and(|prior| prior.as_bytes() >= entry.path.as_bytes()) {
            return Err(MicrosandboxError::Custom(
                "archive entries are not strictly sorted".into(),
            ));
        }
        prior_path = Some(&entry.path);
        if !entry.included {
            if observed.contains_key(&entry.path) {
                return Err(MicrosandboxError::Custom(format!(
                    "omitted archive entry is physically present: {}",
                    entry.path
                )));
            }
            continue;
        }
        if !expected_paths.insert(entry.path.clone()) {
            return Err(MicrosandboxError::Custom(format!(
                "duplicate inventory path: {}",
                entry.path
            )));
        }
        let Some(observed_entry) = observed.get(&entry.path) else {
            return Err(MicrosandboxError::Custom(format!(
                "inventoried entry is missing: {}",
                entry.path
            )));
        };
        if observed_entry.encoded_size != entry.encoded_size
            || observed_entry.apparent_size != entry.apparent_size
            || observed_entry.sparse_ranges != entry.sparse_ranges
        {
            return Err(MicrosandboxError::Custom(format!(
                "archive entry size or sparse map mismatch: {}",
                entry.path
            )));
        }
        match &entry.transport_integrity {
            Some(expected) => {
                validate_archive_transport(expected, &entry.path)?;
                if *expected != observed_entry.transport_integrity {
                    return Err(MicrosandboxError::Custom(format!(
                        "archive member transport integrity mismatch: {}",
                        entry.path
                    )));
                }
            }
            None if requires_transport => {
                return Err(MicrosandboxError::Custom(format!(
                    "archive member is missing required transport integrity: {}",
                    entry.path
                )));
            }
            None => {}
        }
        // File-payload integrity belongs to the snapshot descriptor and is
        // deliberately explicit, even when an old descriptor calls its
        // algorithm plain `sha256`. Descriptor and image entry hashes are
        // archive-level bindings and remain mandatory here.
        if entry.kind != "file-payload"
            && let Some(UpperIntegrity::Sha256 { digest }) = &entry.integrity
        {
            let target = inventory_entry_target(&entry.path, snapshots_dir, cache_dir)?;
            let actual = format!("sha256:{}", hex::encode(file_sha256(&target).await?));
            if actual != *digest {
                return Err(MicrosandboxError::Custom(format!(
                    "archive entry integrity mismatch: {}",
                    entry.path
                )));
            }
        }
        if entry.kind == "snapshot-descriptor" {
            let owner = entry.owner_snapshot.as_deref().ok_or_else(|| {
                MicrosandboxError::Custom("snapshot descriptor has no owner".into())
            })?;
            if !matches!(
                (&entry.integrity, descriptor_digests.get(owner)),
                (Some(UpperIntegrity::Sha256 { digest }), Some(expected)) if digest == expected.as_str()
            ) {
                return Err(MicrosandboxError::Custom(format!(
                    "snapshot descriptor identity mismatch: {}",
                    entry.path
                )));
            }
            descriptor_entries.insert(owner.to_string(), entry.path.clone());
        }
    }
    let physical: HashSet<String> = observed
        .keys()
        .filter(|entry| entry.as_str() != "archive.json")
        .cloned()
        .collect();
    if physical != expected_paths {
        return Err(MicrosandboxError::Custom(
            "archive contains a non-inventoried file".into(),
        ));
    }
    if descriptor_entries != snapshot_map {
        return Err(MicrosandboxError::Custom(
            "archive snapshot descriptor inventory is incomplete".into(),
        ));
    }
    Ok(Some(inventory))
}

async fn validate_released_archive_inventory(
    original_bytes: &[u8],
    inventory: &ReleasedArchiveInventory,
    observed: &HashMap<String, ObservedArchiveEntry>,
    snapshots_dir: &Path,
    cache_dir: &Path,
) -> MicrosandboxResult<()> {
    let canonical = serde_json::to_vec(inventory).map_err(|error| {
        MicrosandboxError::Custom(format!(
            "released archive inventory serialize failed: {error}"
        ))
    })?;
    if canonical != original_bytes {
        return Err(MicrosandboxError::Custom(
            "released archive inventory is not canonical".into(),
        ));
    }
    if inventory.schema != 1 || inventory.artifact != "snapshot-archive" {
        return Err(MicrosandboxError::Custom(
            "unsupported released archive inventory schema or artifact".into(),
        ));
    }
    if inventory.completeness != "boot-complete" {
        return Err(MicrosandboxError::unsupported(
            Operation::SnapshotOps,
            UnsupportedReason::NotAvailable(format!(
                "snapshot archive completeness {} is not supported",
                inventory.completeness
            )),
        ));
    }
    if !inventory.protection_requirements.is_empty() {
        return Err(MicrosandboxError::unsupported(
            Operation::SnapshotOps,
            UnsupportedReason::NotAvailable(
                "released archive protection requirements are not supported".into(),
            ),
        ));
    }
    let requires_transport = match inventory.requires.as_slice() {
        [] => false,
        [requirement] if requirement == ARCHIVE_MEMBER_TRANSPORT_ALGORITHM => true,
        _ => {
            return Err(MicrosandboxError::unsupported(
                Operation::SnapshotOps,
                UnsupportedReason::NotAvailable(format!(
                    "snapshot archive requires unsupported extensions: {:?}",
                    inventory.requires
                )),
            ));
        }
    };
    if inventory
        .suggested_name
        .as_deref()
        .is_some_and(|name| name.is_empty() || name.len() > 255 || name.contains(['/', '\\']))
    {
        return Err(MicrosandboxError::Custom(
            "archive suggested_name is invalid".into(),
        ));
    }

    let mut prior_snapshot: Option<&str> = None;
    let mut snapshot_map = HashMap::new();
    for snapshot in &inventory.snapshots {
        validate_sha256(&snapshot.snapshot_id, "archive snapshot_id")?;
        if prior_snapshot.is_some_and(|prior| prior >= snapshot.snapshot_id.as_str()) {
            return Err(MicrosandboxError::Custom(
                "archive snapshots are not strictly sorted".into(),
            ));
        }
        let expected = format!(
            "snapshots/{}/{DESCRIPTOR_FILENAME}",
            digest_hex(&snapshot.snapshot_id)?
        );
        if snapshot.descriptor != expected {
            return Err(MicrosandboxError::Custom(format!(
                "archive snapshot descriptor path mismatch for {}",
                snapshot.snapshot_id
            )));
        }
        snapshot_map.insert(snapshot.snapshot_id.clone(), snapshot.descriptor.clone());
        prior_snapshot = Some(&snapshot.snapshot_id);
    }
    if !snapshot_map.contains_key(&inventory.head) {
        return Err(MicrosandboxError::Custom(
            "archive head is not exactly one listed snapshot".into(),
        ));
    }

    let mut expected_paths = HashSet::new();
    let mut descriptor_entries = HashMap::new();
    let mut prior_path: Option<&str> = None;
    for entry in &inventory.entries {
        if prior_path.is_some_and(|prior| prior.as_bytes() >= entry.path.as_bytes()) {
            return Err(MicrosandboxError::Custom(
                "archive entries are not strictly sorted".into(),
            ));
        }
        prior_path = Some(&entry.path);
        if !entry.included {
            if observed.contains_key(&entry.path) {
                return Err(MicrosandboxError::Custom(format!(
                    "omitted archive entry is physically present: {}",
                    entry.path
                )));
            }
            continue;
        }
        if !expected_paths.insert(entry.path.clone()) {
            return Err(MicrosandboxError::Custom(format!(
                "duplicate inventory path: {}",
                entry.path
            )));
        }
        let Some(observed_entry) = observed.get(&entry.path) else {
            return Err(MicrosandboxError::Custom(format!(
                "inventoried entry is missing: {}",
                entry.path
            )));
        };
        if observed_entry.encoded_size != entry.encoded_size
            || observed_entry.apparent_size != entry.apparent_size
        {
            return Err(MicrosandboxError::Custom(format!(
                "archive entry size mismatch: {}",
                entry.path
            )));
        }
        match &entry.transport_integrity {
            Some(expected) => {
                validate_archive_transport(expected, &entry.path)?;
                if *expected != observed_entry.transport_integrity {
                    return Err(MicrosandboxError::Custom(format!(
                        "archive member transport integrity mismatch: {}",
                        entry.path
                    )));
                }
            }
            None if requires_transport => {
                return Err(MicrosandboxError::Custom(format!(
                    "archive member is missing required transport integrity: {}",
                    entry.path
                )));
            }
            None => {}
        }
        if entry.kind != "file-payload"
            && let Some(UpperIntegrity::Sha256 { digest }) = &entry.integrity
        {
            let target = inventory_entry_target(&entry.path, snapshots_dir, cache_dir)?;
            let actual = format!("sha256:{}", hex::encode(file_sha256(&target).await?));
            if actual != *digest {
                return Err(MicrosandboxError::Custom(format!(
                    "archive entry integrity mismatch: {}",
                    entry.path
                )));
            }
        }
        if entry.kind == "snapshot-descriptor" {
            let owner = entry.owner_snapshot.as_deref().ok_or_else(|| {
                MicrosandboxError::Custom("snapshot descriptor has no owner".into())
            })?;
            if !matches!(
                &entry.integrity,
                Some(UpperIntegrity::Sha256 { digest }) if digest == owner
            ) {
                return Err(MicrosandboxError::Custom(format!(
                    "snapshot descriptor identity mismatch: {}",
                    entry.path
                )));
            }
            descriptor_entries.insert(owner.to_string(), entry.path.clone());
        }
    }
    let physical: HashSet<String> = observed
        .keys()
        .filter(|entry| entry.as_str() != "archive.json")
        .cloned()
        .collect();
    if physical != expected_paths {
        return Err(MicrosandboxError::Custom(
            "archive contains a non-inventoried file".into(),
        ));
    }
    if descriptor_entries != snapshot_map {
        return Err(MicrosandboxError::Custom(
            "archive snapshot descriptor inventory is incomplete".into(),
        ));
    }
    Ok(())
}

fn validate_archive_transport(
    integrity: &ArchiveTransportIntegrity,
    path: &str,
) -> MicrosandboxResult<()> {
    if integrity.algorithm != ARCHIVE_MEMBER_TRANSPORT_ALGORITHM
        || !integrity.digest.starts_with("blake3:")
        || integrity.digest.len() != "blake3:".len() + 64
        || !integrity.digest["blake3:".len()..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(MicrosandboxError::Custom(format!(
            "invalid archive member transport integrity: {path}"
        )));
    }
    Ok(())
}

fn inventory_entry_target(
    archive_path: &str,
    snapshots_dir: &Path,
    cache_dir: &Path,
) -> MicrosandboxResult<PathBuf> {
    let path = Path::new(archive_path);
    let components = normal_utf8_components(path)?;
    if let Some(target) = owned::archive_target(&components, snapshots_dir) {
        return Ok(target);
    }
    match components.as_slice() {
        ["snapshots", snapshot_id, name]
            if microsandbox_image::snapshot::SnapshotId::new(*snapshot_id).is_ok() =>
        {
            Ok(snapshots_dir.join(snapshot_id).join(name))
        }
        ["layers", name] => Ok(snapshots_dir.join(".archive-layers").join(name)),
        ["checkpoints", snapshot_id, "checkpoint.json"]
            if microsandbox_image::snapshot::SnapshotId::new(*snapshot_id).is_ok() =>
        {
            Ok(snapshots_dir
                .join(snapshot_id)
                .join(CHECKPOINT_DIRECTORY)
                .join("checkpoint.json"))
        }
        [
            "checkpoints",
            snapshot_id,
            "objects",
            "sha256",
            shard,
            object,
        ] if microsandbox_image::snapshot::SnapshotId::new(*snapshot_id).is_ok()
            && valid_checkpoint_object_path(shard, object) =>
        {
            Ok(snapshots_dir
                .join(snapshot_id)
                .join(CHECKPOINT_DIRECTORY)
                .join("objects")
                .join("sha256")
                .join(shard)
                .join(object))
        }
        ["checkpoints", snapshot_id, "layers", name]
            if microsandbox_image::snapshot::SnapshotId::new(*snapshot_id).is_ok()
                && valid_checkpoint_layer_filename(name) =>
        {
            Ok(snapshots_dir
                .join(snapshot_id)
                .join(CHECKPOINT_DIRECTORY)
                .join("layers")
                .join(name))
        }
        ["snapshots", digest, name] if valid_archive_digest_hex(digest) => {
            Ok(snapshots_dir.join(digest).join(name))
        }
        ["files", digest, name] if valid_archive_digest_hex(digest) => {
            Ok(snapshots_dir.join(digest).join(name))
        }
        ["images", kind, name] if is_supported_cache_file(kind, name) => {
            Ok(cache_dir.join(kind).join(name))
        }
        _ => Err(MicrosandboxError::Custom(format!(
            "invalid inventoried archive path: {archive_path}"
        ))),
    }
}

async fn materialize_inventory_layers(
    inventory: &ArchiveInventory,
    snapshots_dir: &Path,
    budget: &mut ImportBudget,
) -> MicrosandboxResult<()> {
    let shared_layers = snapshots_dir.join(".archive-layers");
    let mut materialized = HashSet::new();
    for member in &inventory.members {
        let artifact_dir = snapshots_dir.join(&member.snapshot_id);
        let descriptor_bytes = tokio::fs::read(artifact_dir.join(DESCRIPTOR_FILENAME)).await?;
        let descriptor = microsandbox_image::snapshot::Manifest::from_bytes(&descriptor_bytes)
            .map_err(|error| MicrosandboxError::SnapshotIntegrity(error.to_string()))?;
        let SnapshotState::File(file) = descriptor.state else {
            continue;
        };
        for layer in &file.layers {
            let relative = file.layer_path(layer);
            let source = shared_layers.join(
                relative
                    .file_name()
                    .expect("canonical layer path has a filename"),
            );
            let target = artifact_dir.join(&relative);
            if let Some(parent) = target.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            // Extraction or dependency resolution already charged one copy. Only charge
            // additional member copies; the shared staging file is removed below.
            if !materialized.insert(source.clone()) {
                budget.charge_file(&source).await?;
            }
            let source_clone = source.clone();
            let target_clone = target.clone();
            tokio::task::spawn_blocking(move || {
                microsandbox_utils::copy::fast_copy(&source_clone, &target_clone)
            })
            .await
            .map_err(|error| {
                MicrosandboxError::Custom(format!("archive layer copy task: {error}"))
            })??;
        }
    }
    if shared_layers.exists() {
        tokio::fs::remove_dir_all(shared_layers).await?;
    }
    Ok(())
}

fn validate_inventory_snapshot_bindings(
    inventory: &ArchiveInventory,
    imported: &[Snapshot],
    fs_state_limit: usize,
) -> MicrosandboxResult<()> {
    let snapshots: HashMap<&str, &Snapshot> = imported
        .iter()
        .map(|snapshot| (snapshot.id().as_str(), snapshot))
        .collect();
    if snapshots.len() != inventory.members.len() {
        return Err(MicrosandboxError::Custom(
            "archive snapshot set does not match its inventory".into(),
        ));
    }
    let mut checkpoint_entries = HashMap::new();
    for snapshot in &snapshots {
        if let SnapshotState::Checkpoint(state) = &snapshot.1.manifest().state {
            for member in checkpoint_archive_members(
                snapshot.0,
                &snapshot.1.path().join(CHECKPOINT_DIRECTORY),
                &state.checkpoint_root,
                snapshot.1.manifest(),
                fs_state_limit,
            )? {
                checkpoint_entries.insert(
                    member.archive_path,
                    (snapshot.0.to_string(), member.kind.to_string()),
                );
            }
        } else {
            for member in owned::members(
                snapshot.0,
                snapshot.1.path(),
                &snapshot.1.manifest().owned_volumes()?,
                false,
            )? {
                checkpoint_entries.insert(
                    member.archive_path,
                    (snapshot.0.to_string(), member.kind.to_string()),
                );
            }
        }
    }
    for member in &inventory.members {
        let Some(snapshot) = snapshots.get(member.snapshot_id.as_str()) else {
            return Err(MicrosandboxError::Custom(format!(
                "archive descriptor identity does not match {}",
                member.snapshot_id
            )));
        };
        if snapshot.digest() != member.descriptor_digest {
            return Err(MicrosandboxError::Custom(format!(
                "archive descriptor digest does not match {}",
                member.snapshot_id
            )));
        }
    }
    for entry in inventory.entries.iter().filter(|entry| entry.included) {
        match entry.kind.as_str() {
            "snapshot-descriptor" => {}
            "snapshot-metadata" => {
                let owner = entry.owner_snapshot.as_deref().ok_or_else(|| {
                    MicrosandboxError::Custom("snapshot metadata has no owner snapshot".into())
                })?;
                if !snapshots.contains_key(owner)
                    || entry.path
                        != format!("snapshots/{owner}/{}", super::metadata::METADATA_FILENAME)
                {
                    return Err(MicrosandboxError::Custom(format!(
                        "snapshot metadata binding is invalid: {}",
                        entry.path
                    )));
                }
            }
            "file-payload" => {
                let owner = entry.owner_snapshot.as_deref().ok_or_else(|| {
                    MicrosandboxError::Custom("file payload has no owner snapshot".into())
                })?;
                let snapshot = snapshots.get(owner).ok_or_else(|| {
                    MicrosandboxError::Custom(format!(
                        "file payload owner is not in archive: {owner}"
                    ))
                })?;
                let SnapshotState::File(file) = &snapshot.manifest().state else {
                    return Err(MicrosandboxError::Custom(format!(
                        "checkpoint snapshot has a file payload entry: {owner}"
                    )));
                };
                let mut matching_layer = None;
                for layer in &file.layers {
                    if portable_archive_path(&file.layer_path(layer))? == entry.path {
                        matching_layer = Some(layer);
                        break;
                    }
                }
                if matching_layer.is_none()
                    || matching_layer.and_then(|layer| layer.payload.integrity.as_ref())
                        != entry.integrity.as_ref()
                {
                    return Err(MicrosandboxError::Custom(format!(
                        "file payload binding disagrees with descriptor: {}",
                        entry.path
                    )));
                }
            }
            "checkpoint-root"
            | "checkpoint-object"
            | "checkpoint-disk-layer"
            | "owned-directory-payload"
            | "owned-disk-layer" => {
                let owner = entry.owner_snapshot.as_deref().ok_or_else(|| {
                    MicrosandboxError::Custom(
                        "checkpoint closure member has no owner snapshot".into(),
                    )
                })?;
                let Some((expected_owner, expected_kind)) = checkpoint_entries.get(&entry.path)
                else {
                    return Err(MicrosandboxError::Custom(format!(
                        "checkpoint closure member is not referenced: {}",
                        entry.path
                    )));
                };
                if owner != expected_owner || entry.kind != *expected_kind {
                    return Err(MicrosandboxError::Custom(format!(
                        "checkpoint closure member binding is invalid: {}",
                        entry.path
                    )));
                }
            }
            "image-metadata" | "image-object" => {
                if entry.owner_snapshot.is_some()
                    || !matches!(&entry.integrity, Some(UpperIntegrity::Sha256 { .. }))
                {
                    return Err(MicrosandboxError::Custom(format!(
                        "invalid image entry binding: {}",
                        entry.path
                    )));
                }
            }
            kind => {
                return Err(MicrosandboxError::unsupported(
                    Operation::SnapshotOps,
                    UnsupportedReason::NotAvailable(format!(
                        "snapshot archive entry kind {kind} is not supported"
                    )),
                ));
            }
        }
    }
    Ok(())
}

fn validate_sha256(value: &str, field: &str) -> MicrosandboxResult<()> {
    digest_hex(value)
        .map(|_| ())
        .map_err(|_| MicrosandboxError::Custom(format!("{field} is not a lowercase sha256 digest")))
}

fn normal_utf8_components(path: &Path) -> MicrosandboxResult<Vec<&str>> {
    let mut components = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => {
                let part = part.to_str().ok_or_else(|| {
                    MicrosandboxError::Custom(format!(
                        "archive contains non-utf8 path: {}",
                        path.display()
                    ))
                })?;
                components.push(part);
            }
            _ => {
                return Err(MicrosandboxError::Custom(format!(
                    "archive contains unsafe path: {}",
                    path.display()
                )));
            }
        }
    }
    Ok(components)
}

/// Encode a logical archive path independently of the host path separator.
fn portable_archive_path(path: &Path) -> MicrosandboxResult<String> {
    let components = normal_utf8_components(path)?;
    if components.is_empty()
        || components
            .iter()
            .any(|component| component.is_empty() || component.contains(['/', '\\']))
    {
        return Err(MicrosandboxError::Custom(format!(
            "archive path is not portable: {}",
            path.display()
        )));
    }
    Ok(components.join("/"))
}

fn is_supported_cache_dir(kind: &str) -> bool {
    matches!(kind, "manifests" | "layers" | "fsmeta" | "vmdk")
}

fn is_supported_cache_file(kind: &str, file: &str) -> bool {
    match kind {
        "manifests" => file.ends_with(".json"),
        "layers" | "fsmeta" => file.ends_with(".erofs"),
        "vmdk" => file.ends_with(".vmdk"),
        _ => false,
    }
}

async fn read_budget_manifest(directory: &Path) -> MicrosandboxResult<Manifest> {
    let bytes = tokio::fs::read(directory.join(DESCRIPTOR_FILENAME)).await?;
    Manifest::from_bytes(&bytes)
        .map_err(|error| MicrosandboxError::SnapshotIntegrity(error.to_string()))
}

async fn validate_staged_manifests(
    directories: &[PathBuf],
    budget: &ImportBudget,
) -> MicrosandboxResult<()> {
    if !budget.is_limited() {
        return Ok(());
    }

    for directory in directories {
        budget.validate_manifest(&read_budget_manifest(directory).await?)?;
    }
    Ok(())
}

async fn verify_imported_snapshots(
    local: &LocalContext,
    manifest_dirs: &[PathBuf],
    budget: &ImportBudget,
) -> MicrosandboxResult<Vec<Snapshot>> {
    if manifest_dirs.is_empty() {
        return Err(MicrosandboxError::Custom(
            "archive contained no snapshot manifest".into(),
        ));
    }

    let mut seen = HashSet::new();
    let mut snapshots = Vec::new();
    for dir in manifest_dirs {
        if !seen.insert(dir.clone()) {
            continue;
        }
        let snapshot = store::open_snapshot_leased(local, dir.to_string_lossy().as_ref()).await?;

        // Checkpoint admission must not depend on the optional archive inventory.
        if let SnapshotState::Checkpoint(state) = &snapshot.manifest().state {
            let expected = ObjectId::new(&state.checkpoint_root)
                .map_err(|error| MicrosandboxError::SnapshotIntegrity(error.to_string()))?;

            let closure = CheckpointClosure::open_portable(
                snapshot.path().join(CHECKPOINT_DIRECTORY),
                Some(&expected),
                local.config().fs_state_limit(),
            )
            .map_err(|error| MicrosandboxError::SnapshotIntegrity(error.to_string()))?;

            validate_checkpoint_owned_inventory(snapshot.manifest(), closure.checkpoint())?;
        }

        snapshots.push(snapshot);
    }

    if snapshots.is_empty() {
        return Err(MicrosandboxError::Custom(
            "archive contained no snapshot manifest".into(),
        ));
    }
    for snapshot in &snapshots {
        budget.validate_manifest(snapshot.manifest())?;
    }
    Ok(snapshots)
}

fn select_head_snapshot(snapshots: &[Snapshot]) -> MicrosandboxResult<usize> {
    let imported_ids: HashSet<&str> = snapshots.iter().map(|snap| snap.id().as_str()).collect();
    let parent_ids: HashSet<&str> = snapshots
        .iter()
        .filter_map(|snap| {
            snap.manifest()
                .parent
                .as_ref()
                .map(|parent| parent.as_str())
        })
        .filter(|parent| imported_ids.contains(parent))
        .collect();

    let heads: Vec<usize> = snapshots
        .iter()
        .enumerate()
        .filter(|(_, snap)| !parent_ids.contains(snap.id().as_str()))
        .map(|(index, _)| index)
        .collect();
    match heads.as_slice() {
        [head] => Ok(*head),
        [] => Err(MicrosandboxError::Custom(
            "archive parent graph has no head".into(),
        )),
        _ => Err(MicrosandboxError::Custom(
            "archive parent graph has multiple heads".into(),
        )),
    }
}

async fn install_staged_cache(
    cache_stage: &Path,
    cache_dir: &Path,
    manifest: &microsandbox_image::snapshot::Manifest,
) -> MicrosandboxResult<(microsandbox_image::GlobalCache, bool)> {
    let cache = microsandbox_image::GlobalCache::new_async(cache_dir)
        .await?
        .operation();
    let Some(mut staged) =
        prepare_staged_cache_install(cache_stage, cache_dir, &cache, manifest).await?
    else {
        return Ok((cache, false));
    };
    let metadata = std::mem::take(&mut staged.metadata);
    let publication = cache
        .prepare_image_metadata_install(&staged.reference, metadata)
        .await?;
    let repair = staged.install_backing(cache_dir).await?;
    publication.commit().await?;
    if let Some(repair) = repair {
        repair.finish().await?;
    }
    Ok((cache, true))
}

async fn prepare_staged_cache_install(
    cache_stage: &Path,
    cache_dir: &Path,
    cache: &microsandbox_image::GlobalCache,
    manifest: &microsandbox_image::snapshot::Manifest,
) -> MicrosandboxResult<Option<StagedCacheInstall>> {
    if !contains_files(cache_stage)? {
        return Ok(None);
    }

    let image_ref: microsandbox_image::Reference =
        manifest.image.reference.parse().map_err(|e| {
            MicrosandboxError::Custom(format!("invalid snapshot image reference: {e}"))
        })?;
    let pinned_digest: microsandbox_image::Digest =
        manifest.image.manifest_digest.parse().map_err(|e| {
            MicrosandboxError::Custom(format!("invalid snapshot image digest: {e}"))
        })?;
    let staged_cache = microsandbox_image::GlobalCache::new_async(cache_stage).await?;
    let metadata_path = staged_cache.image_metadata_path(&image_ref);
    let archived_metadata = tokio::fs::read(&metadata_path).await.map_err(|error| {
        MicrosandboxError::Custom(format!(
            "snapshot image cache metadata unavailable for {}: {error}",
            manifest.image.reference
        ))
    })?;
    microsandbox_image::snapshot::manifest::reject_duplicate_json_keys(&archived_metadata)?;
    let metadata = serde_json::from_slice(&archived_metadata)?;
    validate_cached_metadata(manifest, &metadata)?;
    let mut leased_paths = cache.metadata_paths(&metadata)?;
    leased_paths.push(cache.image_metadata_path(&image_ref));
    cache.lease_paths_async(leased_paths).await?;

    let mut expected_files = expected_cache_files(
        &staged_cache,
        &image_ref,
        &metadata,
        &pinned_digest,
        manifest.root_disk.clone(),
    )?;
    ensure_only_expected_cache_files(cache_stage, &expected_files)?;
    // A staged descriptor contains paths on its source host. Check conflicts
    // before deciding whether the destination needs repair.
    let install_vmdk = expected_files.remove(&staged_cache.vmdk_path(&pinned_digest));
    if install_vmdk {
        let vmdk = cache.vmdk_path(&pinned_digest);
        match tokio::fs::symlink_metadata(&vmdk).await {
            Ok(metadata) if metadata.file_type().is_file() => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
            Ok(_) => {
                return Err(MicrosandboxError::SnapshotIntegrity(format!(
                    "image cache descriptor is not a regular file: {}",
                    vmdk.display()
                )));
            }
        }
    }
    expected_files.remove(&metadata_path);
    ensure_cache_targets_compatible(&expected_files, cache_stage, cache_dir).await?;

    let vmdk = if install_vmdk {
        let layers = metadata
            .layers
            .iter()
            .map(|layer| layer.diff_id.parse())
            .collect::<Result<Vec<_>, _>>()?;
        Some(PendingVmdkRepair {
            cache: cache.clone(),
            manifest: pinned_digest,
            layers,
        })
    } else {
        None
    };
    Ok(Some(StagedCacheInstall {
        stage: cache_stage.to_path_buf(),
        reference: image_ref,
        metadata: archived_metadata,
        files: expected_files,
        vmdk,
    }))
}

fn validate_cached_metadata(
    manifest: &microsandbox_image::snapshot::Manifest,
    metadata: &microsandbox_image::CachedImageMetadata,
) -> MicrosandboxResult<()> {
    if metadata.manifest_digest != manifest.image.manifest_digest {
        return Err(MicrosandboxError::Custom(format!(
            "snapshot image metadata digest mismatch: snapshot={}, cache={}",
            manifest.image.manifest_digest, metadata.manifest_digest
        )));
    }
    // Registry metadata stores the selected platform manifest bytes, while `manifest_digest` can
    // legitimately identify the parent OCI index used to pin a multi-platform image. The equality
    // check above binds the cache entry to the snapshot; hashing these different objects against
    // one another rejects valid `--with-image` archives.
    verify_sha256_digest(
        metadata.raw_config_json.as_bytes(),
        &metadata.config_digest,
        "image config",
    )?;
    for layer in &metadata.layers {
        let _: microsandbox_image::Digest = layer
            .digest
            .parse()
            .map_err(|e| MicrosandboxError::Custom(format!("invalid cached layer digest: {e}")))?;
        let _: microsandbox_image::Digest = layer
            .diff_id
            .parse()
            .map_err(|e| MicrosandboxError::Custom(format!("invalid cached layer diff_id: {e}")))?;
    }
    Ok(())
}

fn verify_sha256_digest(bytes: &[u8], digest: &str, label: &str) -> MicrosandboxResult<()> {
    let Some(expected) = digest.strip_prefix("sha256:") else {
        return Err(MicrosandboxError::Custom(format!(
            "{label} digest must use sha256: {digest}"
        )));
    };
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let actual = hex::encode(hasher.finalize());
    if actual != expected {
        return Err(MicrosandboxError::Custom(format!(
            "{label} digest mismatch: expected sha256:{expected}, got sha256:{actual}"
        )));
    }
    Ok(())
}

fn expected_cache_files(
    cache: &microsandbox_image::GlobalCache,
    image_ref: &microsandbox_image::Reference,
    metadata: &microsandbox_image::CachedImageMetadata,
    manifest_digest: &microsandbox_image::Digest,
    root_disk: microsandbox_image::snapshot::SnapshotRootDisk,
) -> MicrosandboxResult<HashSet<PathBuf>> {
    let mut expected = HashSet::new();
    let metadata_path = cache.image_metadata_path(image_ref);
    if !metadata_path.is_file() {
        return Err(MicrosandboxError::Custom(format!(
            "missing staged image metadata: {}",
            metadata_path.display()
        )));
    }
    expected.insert(metadata_path);

    // Metadata-only bundles are complete for a flat root. If any layered payload is
    // included, validate the whole image cache as usual; partial bundles are not accepted.
    let has_layered_payload = cache.fsmeta_erofs_path(manifest_digest).exists()
        || cache.vmdk_path(manifest_digest).exists()
        || metadata.layers.iter().any(|layer| {
            layer
                .diff_id
                .parse::<microsandbox_image::Digest>()
                .is_ok_and(|digest| cache.layer_erofs_path(&digest).exists())
        });
    if root_disk == microsandbox_image::snapshot::SnapshotRootDisk::Flat && !has_layered_payload {
        return Ok(expected);
    }

    let fsmeta = cache.fsmeta_erofs_path(manifest_digest);
    if !cache.is_fsmeta_materialized(manifest_digest) {
        return Err(MicrosandboxError::Custom(format!(
            "missing staged fsmeta artifact: {}",
            fsmeta.display()
        )));
    }
    expected.insert(fsmeta);

    let vmdk = cache.vmdk_path(manifest_digest);
    if !cache.is_vmdk_materialized(manifest_digest) {
        return Err(MicrosandboxError::Custom(format!(
            "missing staged VMDK artifact: {}",
            vmdk.display()
        )));
    }
    expected.insert(vmdk);

    for layer in &metadata.layers {
        let diff_id: microsandbox_image::Digest = layer
            .diff_id
            .parse()
            .map_err(|e| MicrosandboxError::Custom(format!("invalid cached layer diff_id: {e}")))?;
        let layer_path = cache.layer_erofs_path(&diff_id);
        if !cache.is_layer_materialized(&diff_id) {
            return Err(MicrosandboxError::Custom(format!(
                "missing staged layer artifact: {}",
                layer_path.display()
            )));
        }
        expected.insert(layer_path);
    }

    Ok(expected)
}

fn ensure_only_expected_cache_files(
    cache_stage: &Path,
    expected_files: &HashSet<PathBuf>,
) -> MicrosandboxResult<()> {
    let expected_relative = expected_files
        .iter()
        .map(|path| {
            path.strip_prefix(cache_stage)
                .map(Path::to_path_buf)
                .map_err(|_| {
                    MicrosandboxError::Custom(format!(
                        "staged cache path escaped stage: {}",
                        path.display()
                    ))
                })
        })
        .collect::<MicrosandboxResult<HashSet<_>>>()?;
    for file in collect_files(cache_stage)? {
        let relative = file
            .strip_prefix(cache_stage)
            .map(Path::to_path_buf)
            .map_err(|_| {
                MicrosandboxError::Custom(format!(
                    "staged cache path escaped stage: {}",
                    file.display()
                ))
            })?;
        if !expected_relative.contains(&relative) {
            return Err(MicrosandboxError::Custom(format!(
                "archive contains unexpected cache artifact: {}",
                relative.display()
            )));
        }
    }
    Ok(())
}

async fn ensure_cache_targets_compatible(
    sources: &HashSet<PathBuf>,
    cache_stage: &Path,
    cache_dir: &Path,
) -> MicrosandboxResult<()> {
    for source in sources {
        let target = cache_install_target(source, cache_stage, cache_dir)?;
        ensure_cache_target_compatible(source, &target).await?;
    }
    Ok(())
}

async fn install_cache_file(
    source: &Path,
    cache_stage: &Path,
    cache_dir: &Path,
) -> MicrosandboxResult<()> {
    let target = cache_install_target(source, cache_stage, cache_dir)?;
    if let Some(parent) = target.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    match tokio::fs::hard_link(source, &target).await {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            ensure_cache_target_compatible(source, &target).await
        }
        Err(error) => Err(error.into()),
    }
}

fn cache_install_target(
    source: &Path,
    cache_stage: &Path,
    cache_dir: &Path,
) -> MicrosandboxResult<PathBuf> {
    let relative = source.strip_prefix(cache_stage).map_err(|_| {
        MicrosandboxError::Custom(format!(
            "staged cache path escaped stage: {}",
            source.display()
        ))
    })?;
    Ok(cache_dir.join(relative))
}

async fn ensure_cache_target_compatible(source: &Path, target: &Path) -> MicrosandboxResult<()> {
    let metadata = match tokio::fs::symlink_metadata(target).await {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if !metadata.file_type().is_file() {
        return Err(MicrosandboxError::Custom(format!(
            "cache target is not a regular file: {}",
            target.display()
        )));
    }
    if metadata.len() != tokio::fs::metadata(source).await?.len()
        || file_sha256(target).await? != file_sha256(source).await?
    {
        // Image metadata JSON embeds a parsed image config whose labels come from a `HashMap`, so
        // two processes serialize identical metadata with different key order. Accept a JSON
        // target that parses to the same value as the archive copy.
        if target.extension().is_some_and(|ext| ext == "json")
            && json_files_equivalent(source, target).await
        {
            return Ok(());
        }
        return Err(MicrosandboxError::Custom(format!(
            "cache target already exists with different content: {}",
            target.display()
        )));
    }
    Ok(())
}

/// Whether both files parse as JSON documents with equal immutable content, ignoring
/// object key order and host-local auth provenance markers.
async fn json_files_equivalent(source: &Path, target: &Path) -> bool {
    let (Ok(source), Ok(target)) = (tokio::fs::read(source).await, tokio::fs::read(target).await)
    else {
        return false;
    };
    microsandbox_image::image_metadata_json_equivalent(&source, &target)
}

async fn file_sha256(path: &Path) -> MicrosandboxResult<[u8; 32]> {
    let mut file = tokio::fs::File::open(path).await?;
    let mut hasher = Sha256::new();
    // This helper is nested through cache admission and archive restore. An inline array
    // inflates every enclosing future and its debug poll frames; keep the fixed I/O buffer
    // on the heap so ordinary Tokio worker stacks suffice without changing chunk size.
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

fn contains_files(path: &Path) -> MicrosandboxResult<bool> {
    Ok(!collect_files(path)?.is_empty())
}

fn collect_files(path: &Path) -> MicrosandboxResult<Vec<PathBuf>> {
    let mut files = Vec::new();
    if !path.exists() {
        return Ok(files);
    }
    collect_files_inner(path, &mut files)?;
    Ok(files)
}

fn collect_files_inner(path: &Path, files: &mut Vec<PathBuf>) -> MicrosandboxResult<()> {
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_dir() && entry.file_name() == ".msb-leases" {
            continue;
        }
        if file_type.is_dir() {
            collect_files_inner(&entry.path(), files)?;
        } else if file_type.is_file() {
            files.push(entry.path());
        } else {
            return Err(MicrosandboxError::Custom(format!(
                "unsupported staged cache file type: {}",
                entry.path().display()
            )));
        }
    }
    Ok(())
}

fn push_required_cache_file(
    cache_files: &mut Vec<(PathBuf, String)>,
    path: &Path,
    archive_dir: &str,
) -> MicrosandboxResult<()> {
    if !path.is_file() {
        return Err(MicrosandboxError::Custom(format!(
            "required image cache artifact missing: {}",
            path.display()
        )));
    }
    cache_files.push((
        path.to_path_buf(),
        format!("images/{archive_dir}/{}", file_name_str(path)?),
    ));
    Ok(())
}

fn digest_hex(digest: &str) -> MicrosandboxResult<&str> {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return Err(MicrosandboxError::Custom(format!(
            "snapshot identity is not sha256: {digest}"
        )));
    };
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(MicrosandboxError::Custom(format!(
            "snapshot identity is malformed: {digest}"
        )));
    }
    Ok(hex)
}

async fn replace_archive(temp_out: &Path, out: &Path) -> MicrosandboxResult<()> {
    #[cfg(windows)]
    {
        let source = temp_out
            .as_os_str()
            .encode_wide()
            .chain(iter::once(0))
            .collect::<Vec<_>>();
        let destination = out
            .as_os_str()
            .encode_wide()
            .chain(iter::once(0))
            .collect::<Vec<_>>();

        // SAFETY: Both paths are live, NUL-terminated UTF-16 buffers for the
        // duration of the call. The temp file is created beside the target,
        // so replacement stays on one volume and remains atomic.
        let replaced = unsafe {
            MoveFileExW(
                source.as_ptr(),
                destination.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if replaced == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }

    #[cfg(not(windows))]
    tokio::fs::rename(temp_out, out).await?;

    Ok(())
}

fn file_name_str(p: &Path) -> MicrosandboxResult<String> {
    p.file_name()
        .and_then(|s| s.to_str())
        .map(|s| s.to_string())
        .ok_or_else(|| {
            MicrosandboxError::Custom(format!("non-utf8 cache filename: {}", p.display()))
        })
}

async fn resolve_parent_artifact(
    local: &LocalContext,
    child: &Snapshot,
    parent_id: &str,
) -> MicrosandboxResult<PathBuf> {
    // An archive may be installed repeatedly in independent groups. Follow local siblings
    // before consulting the global identity index, where multiple copies are ambiguous.
    if let Some(directory) = super::group::group_path(child.path()) {
        let sibling = directory.join(parent_id);
        if tokio::fs::try_exists(&sibling).await? {
            return Ok(sibling);
        }
    }
    if let Some(handle) = store::lookup_by_digest(local, parent_id).await? {
        return Ok(handle.artifact_path);
    }
    Err(MicrosandboxError::SnapshotNotFound(format!(
        "parent {parent_id} not in local index; ship it alongside or re-save with --with-parents"
    )))
}

//--------------------------------------------------------------------------------------------------
// Functions: Fuzzing Support
//--------------------------------------------------------------------------------------------------

/// Entry point for the archive-walker fuzz target (`sdk/rust/fuzz`): run the full import unpack over arbitrary bytes into throwaway directories. Errors are the expected outcome
/// for malformed input; only panics, overflows, or hangs count as findings.
#[cfg(feature = "fuzzing")]
pub async fn fuzz_unpack_local_snapshot_archive(data: &[u8]) {
    let Ok(snapshots) = tempfile::tempdir() else {
        return;
    };
    let Ok(cache) = tempfile::tempdir() else {
        return;
    };
    let _ = unpack_archive(
        data,
        snapshots.path(),
        cache.path(),
        &mut ImportBudget::unlimited(),
    )
    .await;
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::slice;
    use std::sync::Arc;

    use microsandbox_image::checkpoint::{
        CaptureIntent, CheckpointManifest, ContentRef, DeviceStateRef, DiskGenerationManifest,
        DiskLayerRef, LocalObjectStore, MemoryCaptureMode, MemoryExtent, MemoryExtentContent,
        MemoryManifest, sparse_file_integrity,
    };
    use microsandbox_image::snapshot::{
        CheckpointSnapshotState, DiskLayer, DiskLayerId, FileSnapshotState, ImageRef,
        LayerFileKind, LayerPayload, Manifest, SCHEMA, SnapshotCapture, SnapshotConsistency,
        SnapshotFormat, SnapshotId, SnapshotRootDisk, SnapshotScope, SnapshotState,
    };

    use super::*;
    use crate::Context;

    #[tokio::test]
    async fn bounded_import_limits_expansion_and_keeps_unbounded_import_compatible() {
        let root = tempfile::tempdir().unwrap();
        let backend = crate::test_support::local_backend_builder(root.path().join("home"))
            .build()
            .unwrap();
        let data = grouped_archive_manifest(990, None);
        let artifact = root.path().join("artifact");
        write_grouped_archive_fixture(&artifact, &data);
        let archive = root.path().join("archive.msb");
        save_snapshot(
            &backend,
            artifact.to_str().unwrap(),
            &archive,
            SaveOpts {
                plain_tar: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let file_bytes: u64 = tar::Archive::new(std::fs::File::open(&archive).unwrap())
            .entries()
            .unwrap()
            .map(|entry| entry.unwrap().size())
            .sum();

        {
            let snapshots = backend.checkpoints();
            let groups = backend.snapshots();
            let loaded = groups
                .load_with("bounded", slice::from_ref(&archive), |options| {
                    options.maximum_disk_bytes(file_bytes)
                })
                .await
                .unwrap();
            assert_eq!(
                loaded.checkpoints[0].manifest().await.unwrap().snapshot_id,
                data.snapshot_id
            );

            for (disk_limit, expected) in [
                (0, "must be positive"),
                (file_bytes - 1, "maximum disk size"),
            ] {
                let error = groups
                    .load_with("refused", slice::from_ref(&archive), |options| {
                        options.maximum_disk_bytes(disk_limit)
                    })
                    .await
                    .unwrap_err();
                assert!(error.to_string().contains(expected), "{error}");
                assert!(!backend.snapshots_dir().join("refused").exists());
            }

            let local = &backend;
            for entry in std::fs::read_dir(local.snapshots_dir()).unwrap() {
                let entry = entry.unwrap();
                assert!(
                    !entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with(".msb-snapshot-")
                );
            }
            snapshots
                .load_with_options(
                    &archive,
                    LoadOpts {
                        group: Some("unbounded".into()),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn bounded_batch_import_accepts_more_than_256_entries() {
        let root = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend_builder(root.path().join("home"))
            .build()
            .unwrap();
        let mut archives = Vec::new();
        for index in 0..86 {
            // Repeated members keep group metadata small while all 258 tar entries are admitted.
            let manifest = grouped_archive_manifest(1000, None);
            let artifact = root.path().join("artifact");
            write_grouped_archive_fixture(&artifact, &manifest);
            let archive = root.path().join(format!("archive-{index}.msb"));
            save_snapshot(
                &local,
                artifact.to_str().unwrap(),
                &archive,
                SaveOpts::default(),
            )
            .await
            .unwrap();
            archives.push(archive);
        }

        let loaded = load_snapshots(
            &local,
            &archives,
            LoadOpts::default().maximum_disk_bytes(86 * 8192),
        )
        .await
        .unwrap();

        assert_eq!(loaded.len(), 86);
    }

    #[tokio::test]
    async fn bounded_metadata_rejects_large_bodies_before_writing() {
        use tokio::io::AsyncWriteExt;

        let snapshot = "snap_00000000000000000000000000000001";
        for (name, limit) in [
            ("archive.json".into(), 4096),
            ("archive.json".into(), 4 * 1024 * 1024),
            (format!("snapshots/{snapshot}/snapshot.json"), 1024 * 1024),
            (format!("snapshots/{snapshot}/metadata.json"), 1024 * 1024),
            ("legacy/manifest.json".into(), 1024 * 1024),
            (
                format!("checkpoints/{snapshot}/checkpoint.json"),
                8 * 1024 * 1024,
            ),
        ] {
            let root = tempfile::tempdir().unwrap();
            let snapshots = root.path().join("snapshots");
            let cache = root.path().join("cache");
            std::fs::create_dir_all(&snapshots).unwrap();
            std::fs::create_dir_all(&cache).unwrap();
            let archive = root.path().join("oversized.msb");
            let mut header = Header::new_gnu();
            header.set_path(name).unwrap();
            header.set_size(limit + 1);
            header.set_mode(0o600);
            header.set_cksum();
            // The declared body is intentionally absent: reject its size before writing it.
            let mut encoder = ZstdEncoder::new(tokio::fs::File::create(&archive).await.unwrap());
            encoder.write_all(header.as_bytes()).await.unwrap();
            encoder.shutdown().await.unwrap();
            let reader = BufReader::new(tokio::fs::File::open(&archive).await.unwrap());
            let mut budget = ImportBudget::new(Some(4096)).unwrap();

            let error = unpack_archive(ZstdDecoder::new(reader), &snapshots, &cache, &mut budget)
                .await
                .err()
                .unwrap();

            let expected = if limit == 4096 {
                "maximum disk size"
            } else {
                "metadata exceeds its size limit"
            };
            assert!(error.to_string().contains(expected), "{error}");
            assert_eq!(std::fs::read_dir(&snapshots).unwrap().count(), 0);
            assert_eq!(std::fs::read_dir(&cache).unwrap().count(), 0);
        }
    }

    #[tokio::test]
    async fn bounded_import_counts_sparse_logical_sizes_before_extraction() {
        let root = tempfile::tempdir().unwrap();
        let backend = crate::test_support::local_backend_builder(root.path().join("home"))
            .build()
            .unwrap();
        let names = [
            "upper.ext4",
            "archive.json",
            "snapshot.json",
            "manifest.json",
            "metadata.json",
        ];
        {
            let snapshots = backend.checkpoints();
            for (index, name) in names.into_iter().enumerate() {
                let name = format!("files/{}/{name}", "a".repeat(64));
                let archive = root.path().join(format!("bad-{index}.tar"));
                let mut header = tokio_tar::Header::new_gnu();
                header.set_path(&name).unwrap();
                header.set_mode(0o600);
                header.set_entry_type(EntryType::GNUSparse);
                header.set_size(0);
                let gnu = header.as_gnu_mut().unwrap();
                gnu.realsize.copy_from_slice(b"00400000000\0");
                gnu.sparse[0].offset.copy_from_slice(b"00400000000\0");
                gnu.sparse[0].numbytes.copy_from_slice(b"00000000000\0");
                header.set_cksum();
                let mut bytes = header.as_bytes().to_vec();
                bytes.resize(bytes.len() + 1024, 0);
                std::fs::write(&archive, bytes).unwrap();
                let error = snapshots
                    .load_with_options(&archive, LoadOpts::default().maximum_disk_bytes(4096))
                    .await
                    .unwrap_err();
                assert!(error.to_string().contains("maximum disk size"), "{error}");
            }
            let archive = root.path().join("aggregate.tar");
            let mut bytes = Vec::new();
            for index in 0..2 {
                let mut header = tokio_tar::Header::new_gnu();
                header
                    .set_path(format!("files/{}/upper-{index}.ext4", "a".repeat(64)))
                    .unwrap();
                header.set_mode(0o600);
                header.set_entry_type(EntryType::GNUSparse);
                header.set_size(0);
                let gnu = header.as_gnu_mut().unwrap();
                gnu.realsize.copy_from_slice(b"00400000000\0");
                gnu.sparse[0].offset.copy_from_slice(b"00400000000\0");
                gnu.sparse[0].numbytes.copy_from_slice(b"00000000000\0");
                header.set_cksum();
                bytes.extend_from_slice(header.as_bytes());
            }
            bytes.resize(bytes.len() + 1024, 0);
            std::fs::write(&archive, bytes).unwrap();
            let error = snapshots
                .load_with_options(
                    &archive,
                    LoadOpts::default().maximum_disk_bytes(64 * 1024 * 1024),
                )
                .await
                .unwrap_err();
            assert!(error.to_string().contains("maximum disk size"), "{error}");
        }
    }

    #[tokio::test]
    async fn import_requires_durable_ownership_and_recovers_failed_completion() {
        use sea_orm::{ActiveModelTrait, ActiveValue::Set, ConnectionTrait, EntityTrait};
        let root = tempfile::tempdir().unwrap();
        let source = crate::test_support::local_backend_builder(root.path().join("source"))
            .build()
            .unwrap();
        let data = grouped_archive_manifest(991, None);
        let artifact = root.path().join("artifact");
        write_grouped_archive_fixture(&artifact, &data);
        let archive = root.path().join("archive.msb");
        save_snapshot(
            &source,
            artifact.to_str().unwrap(),
            &archive,
            SaveOpts::default(),
        )
        .await
        .unwrap();
        for block_prepare in [true, false] {
            let destination = crate::test_support::local_backend_builder(
                root.path().join(format!("destination-{block_prepare}")),
            )
            .build()
            .unwrap();
            let db = destination.db().await.unwrap();
            let condition = if block_prepare {
                "1"
            } else {
                "NEW.availability = 'ready'"
            };
            db.write().execute_unprepared(&format!("CREATE TRIGGER fail_publication BEFORE INSERT ON snapshot_index WHEN {condition} BEGIN SELECT RAISE(FAIL, 'injected catalog failure'); END")).await.unwrap();
            let error = load_snapshot(&destination, &archive, None)
                .await
                .unwrap_err();
            assert!(
                error.to_string().contains("injected catalog failure"),
                "{error}"
            );
            let MicrosandboxError::SnapshotImport(details) = &error else {
                panic!("import discarded publication context: {error}");
            };
            assert_eq!(
                details.outcome,
                if block_prepare {
                    crate::SnapshotImportOutcome::NotCommitted
                } else {
                    crate::SnapshotImportOutcome::Committed
                }
            );
            assert_eq!(details.archives, vec![archive.clone()]);
            let group = details.group_path.as_ref().unwrap();
            if block_prepare {
                assert!(!group.join(super::super::group::GROUP_FILENAME).exists());
                assert!(
                    store::list_dir(&destination, &destination.snapshots_dir())
                        .await
                        .unwrap()
                        .is_empty()
                );
            } else {
                let journal: serde_json::Value = serde_json::from_slice(
                    &std::fs::read(group.join(".group-transaction/intent.json")).unwrap(),
                )
                .unwrap();
                assert_eq!(journal["operation"], details.operation_id);
            }
            let rows = crate::db::entity::snapshot::Entity::find()
                .all(db.read())
                .await
                .unwrap();
            if block_prepare {
                assert!(rows.is_empty());
            } else {
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0].availability, "publishing");
                assert!(
                    Path::new(&rows[0].artifact_path)
                        .join(DESCRIPTOR_FILENAME)
                        .exists()
                );
            }
            if !block_prepare {
                // Reproduce the noncanonical reservation left by older imports.
                let path = Path::new(&rows[0].artifact_path);
                #[cfg(unix)]
                let alias = {
                    let alias = root.path().join("recovery-alias");
                    std::os::unix::fs::symlink(path.parent().unwrap(), &alias).unwrap();
                    alias.join(path.file_name().unwrap())
                };
                #[cfg(windows)]
                let alias = PathBuf::from(rows[0].artifact_path.trim_start_matches(r"\\?\"));
                assert_ne!(alias, path);

                let mut legacy: crate::db::entity::snapshot::ActiveModel = rows[0].clone().into();
                legacy.artifact_path = Set(alias.display().to_string());
                legacy.group_path = Set(Some(alias.parent().unwrap().display().to_string()));
                legacy.insert(db.write()).await.unwrap();
            }
            db.write()
                .execute_unprepared("DROP TRIGGER fail_publication")
                .await
                .unwrap();
            let repaired = store::list_indexed(&destination).await.unwrap();
            assert_eq!(repaired.len(), usize::from(!block_prepare));
            let rows = crate::db::entity::snapshot::Entity::find()
                .all(db.read())
                .await
                .unwrap();
            assert_eq!(rows.len(), repaired.len(), "recovery retained an alias row");
            if let Some(snapshot) = repaired.first() {
                assert_eq!(snapshot.availability, "ready");
            }
            // A failed first import must not strand its name as an empty visible group;
            // both pre-commit failure and lost post-commit completion are safe to retry.
            let retry = load_snapshot_with_options(
                &destination,
                &archive,
                LoadOpts {
                    group: Some(group.file_name().unwrap().to_str().unwrap().to_owned()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            assert!(retry.artifact_path.join(DESCRIPTOR_FILENAME).exists());
            assert_eq!(store::list_indexed(&destination).await.unwrap().len(), 1);
        }
    }

    #[tokio::test]
    async fn external_import_alias_has_one_row_and_preserves_distinct_copies() {
        use sea_orm::EntityTrait;

        let root = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend_builder(root.path().join("home"))
            .build()
            .unwrap();
        let manifest = grouped_archive_manifest(992, None);
        let artifact = root.path().join("artifact");
        write_grouped_archive_fixture(&artifact, &manifest);
        let archive = root.path().join("archive.msb");
        save_snapshot(
            &local,
            artifact.to_str().unwrap(),
            &archive,
            SaveOpts::default(),
        )
        .await
        .unwrap();
        let external = root.path().join("external");
        #[cfg(unix)]
        {
            let target = root.path().join("target");
            std::fs::create_dir(&target).unwrap();
            std::os::unix::fs::symlink(&target, &external).unwrap();
        }
        let opts = LoadOpts {
            dest: Some(external.join("snapshots")),
            group: Some("imported".into()),
            ..Default::default()
        };

        let mut imported = None;
        for _ in 0..2 {
            imported = Some(
                load_snapshot_with_options(&local, &archive, opts.clone())
                    .await
                    .unwrap(),
            );
            let rows = crate::db::entity::snapshot::Entity::find()
                .all(local.db().await.unwrap().read())
                .await
                .unwrap();
            assert_eq!(rows.len(), 1, "import left a second catalog address");
            assert_eq!(rows[0].availability, "ready");
            assert_eq!(
                Path::new(&rows[0].artifact_path),
                imported.as_ref().unwrap().path().canonicalize().unwrap()
            );
        }

        let other = load_snapshot_with_options(
            &local,
            &archive,
            LoadOpts {
                dest: Some(root.path().join("other")),
                group: Some("imported".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(store::list_indexed(&local).await.unwrap().len(), 2);

        store::remove_snapshot(&local, imported.unwrap().path().to_str().unwrap(), false)
            .await
            .unwrap();
        let remaining = store::list_indexed(&local).await.unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].path(), other.path().canonicalize().unwrap());
        assert!(other.path().join(DESCRIPTOR_FILENAME).exists());
    }

    #[tokio::test]
    async fn extraction_never_overwrites_an_existing_file() {
        let temporary = tempfile::tempdir().unwrap();
        let target = temporary.path().join("disk.ext4");
        std::fs::write(&target, b"retained").unwrap();
        let mut bytes = b"replaced".as_slice();
        assert!(
            unpack_dense_entry(
                &mut bytes,
                8,
                &target,
                "file-payload",
                "files/digest/disk.ext4"
            )
            .await
            .is_err()
        );
        assert_eq!(std::fs::read(target).unwrap(), b"retained");
    }

    #[tokio::test]
    async fn released_archive_uses_the_descriptors_payload_filename() {
        use tokio::io::AsyncWriteExt;

        for (with_parent, compressed) in
            [(false, false), (false, true), (true, false), (true, true)]
        {
            let temporary = tempfile::tempdir().unwrap();
            let local = crate::test_support::local_backend_builder(temporary.path().join("home"))
                .build()
                .unwrap();
            let descriptor = serde_json::to_vec(&serde_json::json!({
            "schema": 1, "artifact": "snapshot", "scope": "disk",
            "created_at": "2026-05-01T12:00:00Z", "parent": null,
            "image": {"ref": "alpine:3.21", "manifest_digest": format!("sha256:{}", "a".repeat(64))},
            "source_sandbox": "previous", "labels": {},
            "state": {"kind": "file", "format": "raw", "fstype": "ext4",
                "upper": {"file": "archive.json", "size_bytes": 7, "integrity": null}},
            "extensions": {}, "requires": []
        })).unwrap();
            let parent = if with_parent {
                let parent =
                    microsandbox_types::snapshot::cloud_manifest::Manifest::from_bytes(&descriptor)
                        .unwrap();
                Some((
                    parent.digest().unwrap(),
                    parent.to_canonical_bytes().unwrap(),
                ))
            } else {
                None
            };
            let descriptor = if let Some((digest, _)) = &parent {
                let mut value: serde_json::Value = serde_json::from_slice(&descriptor).unwrap();
                value["parent"] = serde_json::Value::String(digest.clone());
                value["created_at"] = serde_json::Value::String("2026-05-02T12:00:00Z".into());
                serde_json::to_vec(&value).unwrap()
            } else {
                descriptor
            };
            let manifest =
                microsandbox_types::snapshot::cloud_manifest::Manifest::from_bytes(&descriptor)
                    .unwrap();
            let digest = manifest.digest().unwrap();
            let digest = digest.strip_prefix("sha256:").unwrap();
            for (directory, payload_name) in [
                (digest, "archive.json"),
                (digest, "upper.ext4"),
                ("not-an-id", "archive.json"),
            ] {
                let archive = temporary.path().join(format!("{payload_name}.tar"));
                let mut builder = tar::Builder::new(std::fs::File::create(&archive).unwrap());
                for (name, bytes) in [
                    (
                        format!("snapshots/{directory}/snapshot.json"),
                        descriptor.as_slice(),
                    ),
                    (
                        format!("files/{digest}/{payload_name}"),
                        b"payload".as_slice(),
                    ),
                ] {
                    let mut header = tar::Header::new_gnu();
                    header.set_mode(0o600);
                    header.set_size(bytes.len() as u64);
                    header.set_cksum();
                    builder.append_data(&mut header, name, bytes).unwrap();
                }
                // Put the parent after the head: inspection must not retain all descriptors
                // to recover the selected child's metadata from this supported ordering.
                if let Some((digest, descriptor)) = &parent {
                    let digest = digest.strip_prefix("sha256:").unwrap();
                    for (name, bytes) in [
                        (
                            format!("snapshots/{digest}/snapshot.json"),
                            descriptor.as_slice(),
                        ),
                        (
                            format!("files/{digest}/archive.json"),
                            b"payload".as_slice(),
                        ),
                    ] {
                        let mut header = tar::Header::new_gnu();
                        header.set_mode(0o600);
                        header.set_size(bytes.len() as u64);
                        header.set_cksum();
                        builder.append_data(&mut header, name, bytes).unwrap();
                    }
                }
                builder.finish().unwrap();
                drop(builder);

                if compressed {
                    let bytes = tokio::fs::read(&archive).await.unwrap();
                    let file = tokio::fs::File::create(&archive).await.unwrap();
                    let mut encoder = ZstdEncoder::new(file);
                    encoder.write_all(&bytes).await.unwrap();
                    encoder.shutdown().await.unwrap();
                }

                let mut inspected = crate::SandboxConfig::default();
                let inspection = inspected.apply_archive_metadata(&archive).await;
                if directory == "not-an-id" {
                    assert!(
                        inspection
                            .unwrap_err()
                            .to_string()
                            .contains("unsupported path")
                    );
                    assert!(load_snapshot(&local, &archive, None).await.is_err());
                    continue;
                }
                inspection.unwrap();
                if with_parent && payload_name == "archive.json" {
                    let error = load_snapshot_with_options(
                        &local,
                        &archive,
                        LoadOpts {
                            group: Some("over-budget".into()),
                            ..Default::default()
                        }
                        .maximum_disk_bytes(10),
                    )
                    .await
                    .unwrap_err();
                    assert!(error.to_string().contains("maximum disk size"), "{error}");
                    assert!(!local.snapshots_dir().join("over-budget").exists());
                }
                let result = load_snapshot(&local, &archive, None).await;
                if payload_name == "archive.json" {
                    let loaded = result.unwrap();
                    let snapshot = store::open_snapshot(&local, &loaded.path().to_string_lossy())
                        .await
                        .unwrap();
                    assert_eq!(
                        inspected
                            .restore_resources
                            .archive_manifest
                            .unwrap()
                            .digest()
                            .unwrap(),
                        snapshot.manifest().digest().unwrap(),
                        "metadata inspection and extraction must translate released descriptors identically"
                    );
                    let layer = &snapshot.manifest().state.as_file().unwrap().layers[0];
                    assert_eq!(
                        std::fs::read(snapshot.layer_path(layer)).unwrap(),
                        b"payload"
                    );
                    let mut budget = ImportBudget::new(Some(6)).unwrap();
                    let base =
                        delta::open_base(&local, archive.to_str().unwrap(), &mut budget).await;
                    let error = match base {
                        Err(error) => error,
                        Ok(_) => panic!("legacy base bypassed the size limit"),
                    };
                    assert!(error.to_string().contains("maximum disk size"), "{error}");
                } else {
                    assert!(
                        result.is_err(),
                        "a conventional filename must not replace the declared one"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn v066_archive_metadata_matches_extraction_and_defers_payload_checks() {
        use tokio::io::AsyncWriteExt;

        let descriptor = serde_json::to_vec(&serde_json::json!({
            "schema": 1,
            "format": "raw",
            "fstype": "ext4",
            "image": {"ref": "alpine:3.21", "manifest_digest": format!("sha256:{}", "a".repeat(64))},
            "parent": null,
            "created_at": "2026-05-01T12:00:00Z",
            "labels": {},
            "upper": {"file": "upper.ext4", "size_bytes": 4096, "integrity": null},
            "source_sandbox": "legacy-source"
        })).unwrap();

        for compressed in [false, true] {
            for wrong_size in [false, true] {
                let directory = tempfile::tempdir().unwrap();
                let home = directory.path().join("home");
                let local = crate::test_support::local_backend_builder(&home)
                    .build()
                    .unwrap();

                let archive = directory.path().join("legacy.msnap");
                let payload = vec![0x5a; if wrong_size { 4095 } else { 4096 }];
                let mut builder = tar::Builder::new(Vec::new());

                for (name, bytes) in [
                    ("legacy/manifest.json", descriptor.as_slice()),
                    ("legacy/upper.ext4", payload.as_slice()),
                ] {
                    let mut header = tar::Header::new_gnu();
                    header.set_mode(0o600);
                    header.set_size(bytes.len() as u64);
                    header.set_cksum();
                    builder.append_data(&mut header, name, bytes).unwrap();
                }

                builder.finish().unwrap();
                let bytes = builder.into_inner().unwrap();

                if compressed {
                    let file = tokio::fs::File::create(&archive).await.unwrap();
                    let mut encoder = ZstdEncoder::new(file);
                    encoder.write_all(&bytes).await.unwrap();
                    encoder.shutdown().await.unwrap();
                } else {
                    std::fs::write(&archive, bytes).unwrap();
                }

                let mut inspected = crate::SandboxConfig::default();
                inspected.apply_archive_metadata(&archive).await.unwrap();

                let admitted = inspected.restore_resources.archive_manifest.unwrap();
                assert_eq!(admitted.state.as_file().unwrap().virtual_size, 4096);
                assert_eq!(
                    admitted.capture.source_lineage.as_deref(),
                    Some("legacy-source")
                );
                assert!(
                    !home
                        .join("snapshots")
                        .join(admitted.snapshot_id.as_str())
                        .exists()
                );

                let loaded = load_snapshot(&local, &archive, None).await;

                if wrong_size {
                    let error = match loaded {
                        Ok(_) => panic!("extraction must verify the actual legacy payload size"),
                        Err(error) => error.to_string(),
                    };

                    assert!(error.contains("legacy_payload_size_mismatch"), "{error}");
                    continue;
                }

                let loaded = loaded.unwrap();
                let snapshot = store::open_snapshot(&local, &loaded.path().to_string_lossy())
                    .await
                    .unwrap();
                assert_eq!(
                    admitted.digest().unwrap(),
                    snapshot.manifest().digest().unwrap()
                );
                let file = snapshot.manifest().state.as_file().unwrap();
                assert_eq!(
                    std::fs::read(snapshot.layer_path(&file.layers[0])).unwrap(),
                    payload
                );
            }
        }
    }

    #[tokio::test]
    async fn direct_materialization_future_has_bounded_stack_footprint() {
        let temporary = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend_builder(temporary.path().join("home"))
            .build()
            .unwrap();
        let archive = temporary.path().join("unused.msb");
        let child = temporary.path().join("unused-child");
        let choices = Default::default();
        let future = materialize_archive_for_child_with_base(
            &local, &archive, &child, false, None, &choices,
        );
        let bytes = std::mem::size_of_val(&future);
        assert!(
            bytes < 32 * 1024,
            "large nested restore futures must be boxed near their source: {bytes}"
        );
    }

    pub(super) fn grouped_archive_manifest(id: u128, parent: Option<&Manifest>) -> Manifest {
        let layer_id = DiskLayerId::new(format!("layer_{id:032x}")).unwrap();
        Manifest {
            schema: SCHEMA.into(),
            snapshot_id: SnapshotId::new(format!("snap_{id:032x}")).unwrap(),
            scope: SnapshotScope::Disk,
            state: SnapshotState::File(FileSnapshotState {
                disk_format: SnapshotFormat::Raw,
                filesystem: "ext4".into(),
                virtual_size: 4096,
                head: layer_id.clone(),
                layers: vec![DiskLayer {
                    layer_id,
                    format: SnapshotFormat::Raw,
                    virtual_size: 4096,
                    backing: None,
                    payload: LayerPayload {
                        file_kind: LayerFileKind::Regular,
                        integrity: None,
                    },
                }],
            }),
            capture: SnapshotCapture {
                created_at: "2026-09-10T00:00:00Z".into(),
                source_lineage: None,
                source_checkpoint: None,
                consistency: SnapshotConsistency::CrashConsistent,
            },
            image: ImageRef {
                reference: "docker.io/library/alpine:3.20".into(),
                manifest_digest: format!("sha256:{}", "a".repeat(64)),
            },
            root_disk: SnapshotRootDisk::Managed,
            parent: parent.map(|parent| parent.snapshot_id.clone()),
            extensions: BTreeMap::new(),
            requires: Vec::new(),
        }
    }

    pub(super) fn write_grouped_archive_fixture(path: &Path, manifest: &Manifest) {
        std::fs::create_dir_all(path).unwrap();
        std::fs::write(
            path.join(DESCRIPTOR_FILENAME),
            manifest.to_canonical_bytes().unwrap(),
        )
        .unwrap();
        let SnapshotState::File(state) = &manifest.state else {
            unreachable!()
        };
        for layer in &state.layers {
            let payload = path.join(state.layer_path(layer));
            std::fs::create_dir_all(payload.parent().unwrap()).unwrap();
            std::fs::write(payload, vec![42; layer.virtual_size as usize]).unwrap();
        }
    }

    async fn publish_shared_layer_fixture(
        local: &LocalContext,
        parent: &Manifest,
        child: &Manifest,
    ) {
        let group = super::super::group::ensure(&local.snapshots_dir(), Some("source"))
            .await
            .unwrap();
        let stage = tempfile::tempdir().unwrap();
        for manifest in [parent, child] {
            write_grouped_archive_fixture(
                &stage.path().join(manifest.snapshot_id.as_str()),
                manifest,
            );
        }
        let aliases = BTreeMap::from([
            (parent.snapshot_id.to_string(), "base".into()),
            (child.snapshot_id.to_string(), "child".into()),
        ]);
        super::super::group::publish(&group, stage.path(), &aliases, &child.snapshot_id, false)
            .await
            .unwrap();
        store::reindex_dir(local, &local.snapshots_dir())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn shared_file_layer_conflicts_preserve_existing_archive() {
        for conflict in ["bytes", "virtual_size", "integrity"] {
            let home = tempfile::tempdir().unwrap();
            let local = crate::test_support::local_backend_builder(home.path())
                .build()
                .unwrap();
            let parent = grouped_archive_manifest(1, None);
            let mut child = grouped_archive_manifest(2, Some(&parent));
            child.state = parent.state.clone();
            let SnapshotState::File(file) = &mut child.state else {
                unreachable!()
            };
            if conflict == "virtual_size" {
                file.virtual_size = 8192;
                file.layers[0].virtual_size = 8192;
            } else if conflict == "integrity" {
                file.layers[0].payload.integrity = Some(UpperIntegrity::Sha256 {
                    digest: format!("sha256:{}", hex::encode(Sha256::digest(vec![42; 4096]))),
                });
            }
            publish_shared_layer_fixture(&local, &parent, &child).await;
            if conflict == "bytes" {
                let snapshot = store::open_snapshot_leased(&local, "source:child")
                    .await
                    .unwrap();
                let SnapshotState::File(file) = &snapshot.manifest().state else {
                    unreachable!()
                };
                std::fs::write(snapshot.layer_path(&file.layers[0]), vec![43; 4096]).unwrap();
            }
            let archive = home.path().join("existing.msb");
            std::fs::write(&archive, b"existing archive").unwrap();

            let error = save_snapshot(
                &local,
                "source:child",
                &archive,
                SaveOpts {
                    with_parents: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();

            assert!(
                error
                    .to_string()
                    .contains("conflicting shared snapshot layer"),
                "{conflict}: {error}"
            );
            assert_eq!(std::fs::read(&archive).unwrap(), b"existing archive");
            assert!(!std::fs::read_dir(home.path()).unwrap().any(|entry| {
                entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".existing.msb.tmp.")
            }));
        }
    }

    #[tokio::test]
    async fn shared_layer_fingerprint_ignores_hole_allocation() {
        let directory = tempfile::tempdir().unwrap();
        let sparse = directory.path().join("sparse.raw");
        let allocated = directory.path().join("allocated.raw");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&sparse)
            .unwrap();
        extent::mark_sparse(&file).unwrap();
        file.set_len(4 * 1024 * 1024).unwrap();
        std::fs::write(&allocated, vec![0; 4 * 1024 * 1024]).unwrap();
        let mut fingerprints = HashMap::new();

        assert_eq!(
            shared_layer_fingerprint(&sparse, &mut fingerprints)
                .await
                .unwrap(),
            shared_layer_fingerprint(&allocated, &mut fingerprints)
                .await
                .unwrap()
        );
        assert_eq!(fingerprints.len(), 2);
    }

    #[tokio::test]
    async fn shared_layer_fingerprint_handles_large_holes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("large-hole.raw");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        extent::mark_sparse(&file).unwrap();
        let logical_size = 64 * 1024 * 1024 * 1024;
        file.set_len(logical_size).unwrap();
        let Some(map) = ExtentMap::scan_file(&file).unwrap() else {
            // Dense fallback is covered separately; this control requires extent support.
            return;
        };
        assert!(map.data_bytes() < logical_size);

        let fingerprint = shared_layer_fingerprint(&path, &mut HashMap::new())
            .await
            .unwrap();

        assert!(matches!(fingerprint, UpperIntegrity::FileMerkleBlake3V1 {
            logical_size: size, ..
        } if size == logical_size));
    }

    #[tokio::test]
    async fn with_parents_round_trips_a_shared_raw_qcow_chain() {
        for plain_tar in [true, false] {
            let home = tempfile::tempdir().unwrap();
            let local = crate::test_support::local_backend_builder(home.path())
                .build()
                .unwrap();
            let parent = grouped_archive_manifest(1, None);
            let mut child = grouped_archive_manifest(2, Some(&parent));
            child.state = parent.state.clone();
            let SnapshotState::File(file) = &mut child.state else {
                unreachable!()
            };
            let parent_layer = file.layers[0].layer_id.clone();
            let child_layer = DiskLayerId::new(format!("layer_{:032x}", 2)).unwrap();
            file.head = child_layer.clone();
            file.disk_format = SnapshotFormat::Qcow2;
            file.layers.push(DiskLayer {
                layer_id: child_layer,
                format: SnapshotFormat::Qcow2,
                virtual_size: 4096,
                backing: Some(parent_layer),
                payload: LayerPayload {
                    file_kind: LayerFileKind::Regular,
                    integrity: None,
                },
            });
            publish_shared_layer_fixture(&local, &parent, &child).await;
            let source = store::open_snapshot_leased(&local, "source:child")
                .await
                .unwrap();
            let SnapshotState::File(file) = &source.manifest().state else {
                unreachable!()
            };
            let raw = source.layer_path(&file.layers[0]);
            let qcow = source.layer_path(&file.layers[1]);
            std::fs::remove_file(&qcow).unwrap();
            microsandbox_image::checkpoint::create_qcow2_overlay(&qcow, 4096, &raw, "raw")
                .await
                .unwrap();
            let expected = [std::fs::read(&raw).unwrap(), std::fs::read(&qcow).unwrap()];
            let archive = home.path().join("mixed.msb");

            save_snapshot(
                &local,
                "source:child",
                &archive,
                SaveOpts {
                    with_parents: true,
                    plain_tar,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            let loaded = load_snapshot(&local, &archive, None).await.unwrap();
            let restored = store::open_snapshot_leased(&local, loaded.path().to_str().unwrap())
                .await
                .unwrap();

            let SnapshotState::File(file) = &restored.manifest().state else {
                unreachable!()
            };
            assert_eq!(file.layers.len(), 2);
            for (layer, bytes) in file.layers.iter().zip(&expected) {
                assert_eq!(std::fs::read(restored.layer_path(layer)).unwrap(), *bytes);
            }
        }
    }

    #[tokio::test]
    async fn with_parents_exports_a_shared_file_layer_once() {
        let home = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend_builder(home.path())
            .build()
            .unwrap();
        let parent = grouped_archive_manifest(1, None);
        let mut child = grouped_archive_manifest(2, Some(&parent));
        child.state = parent.state.clone();
        publish_shared_layer_fixture(&local, &parent, &child).await;
        let archive = home.path().join("shared-layers.msb");

        save_snapshot(
            &local,
            "source:child",
            &archive,
            SaveOpts {
                with_parents: true,
                plain_tar: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let loaded = load_snapshot(&local, &archive, None).await.unwrap();

        assert_eq!(loaded.id(), child.snapshot_id.as_str());
        let loaded_group = loaded.group().unwrap();
        for (name, manifest) in [("base", &parent), ("child", &child)] {
            let restored = store::get_handle(&local, &format!("{loaded_group}:{name}"))
                .await
                .unwrap();
            assert_eq!(restored.id(), manifest.snapshot_id.as_str());
        }
        let mut archive = tar::Archive::new(std::fs::File::open(&archive).unwrap());
        let mut paths = Vec::new();
        let mut inventory = None;
        for entry in archive.entries().unwrap() {
            let entry = entry.unwrap();
            let path = entry.path().unwrap().into_owned();
            if path == Path::new("archive.json") {
                inventory = Some(serde_json::from_reader::<_, ArchiveInventory>(entry).unwrap());
            }
            paths.push(path);
        }
        assert_eq!(paths.iter().collect::<HashSet<_>>().len(), paths.len());
        assert_eq!(
            paths
                .iter()
                .filter(|path| path.starts_with("layers"))
                .count(),
            1
        );
        let inventory = inventory.unwrap();
        let shared = inventory
            .entries
            .iter()
            .find(|entry| entry.kind == "file-payload")
            .unwrap();
        assert_eq!(
            shared.owner_snapshot.as_deref(),
            Some(child.snapshot_id.as_str())
        );
        assert!(
            shared.integrity.is_none(),
            "transient equality fingerprints are not persisted"
        );
    }

    #[tokio::test]
    async fn public_import_reports_bundled_members_reuse_and_its_own_head_decision() {
        let home = tempfile::tempdir().unwrap();
        let local = std::sync::Arc::new(
            crate::test_support::local_backend_builder(home.path())
                .build()
                .unwrap(),
        );
        let parent = grouped_archive_manifest(71, None);
        let child = grouped_archive_manifest(72, Some(&parent));
        let source = super::super::group::ensure(&local.snapshots_dir(), Some("source"))
            .await
            .unwrap();
        let stage = tempfile::tempdir().unwrap();
        for manifest in [&parent, &child] {
            write_grouped_archive_fixture(
                &stage.path().join(manifest.snapshot_id.as_str()),
                manifest,
            );
        }
        super::super::group::publish(
            &source,
            stage.path(),
            &BTreeMap::new(),
            &child.snapshot_id,
            false,
        )
        .await
        .unwrap();
        let archive = home.path().join("history.msb");
        save_snapshot(
            &local,
            "source",
            &archive,
            SaveOpts::default().with_parents(),
        )
        .await
        .unwrap();
        let external = home.path().join("external");
        {
            use crate::Context as _;
            let files = vec![archive.clone(), archive.clone()];
            let first = local
                .snapshots()
                .load_with("received", &files, |load| load.dest_dir(&external))
                .await
                .unwrap();
            assert_eq!(first.snapshot.name(), "received");
            assert_eq!(
                first.added,
                vec![parent.snapshot_id.clone(), child.snapshot_id.clone()]
            );
            assert!(first.reused.is_empty());
            assert_eq!(
                first.checkpoints.len(),
                2,
                "bundled dependencies must appear exactly once"
            );
            assert_eq!(
                first.head_update.head.as_deref(),
                Some(child.snapshot_id.as_str())
            );
            assert_eq!(
                first.head_update.reason,
                crate::HeadUpdateReason::Initialized
            );
            assert!(!first.operation_id.is_empty());
            assert!(first.warnings.is_empty());
            let retry = local
                .snapshots()
                .load_with("received", &files, |load| load.dest_dir(&external))
                .await
                .unwrap();
            assert_ne!(first.operation_id, retry.operation_id);
            assert!(retry.added.is_empty());
            assert_eq!(retry.reused, first.added);
            assert_eq!(retry.head_update.reason, crate::HeadUpdateReason::Unchanged);
            assert!(!retry.head_update.changed);
            retry.snapshot.clear_head().await.unwrap();
            assert!(retry.snapshot.head().await.unwrap().is_none());
            assert_eq!(
                first.head_update.head.as_deref(),
                Some(child.snapshot_id.as_str()),
                "a result must not reread mutable head state"
            );
            let invalid = home.path().join("broken.msb");
            std::fs::write(&invalid, b"not an archive").unwrap();
            let error = local
                .snapshots()
                .load_with("received", &[archive, invalid], |load| {
                    load.dest_dir(&external)
                })
                .await
                .unwrap_err();
            let MicrosandboxError::SnapshotImport(details) = error else {
                panic!("expected structured import error")
            };
            assert_eq!(details.outcome, crate::SnapshotImportOutcome::NotCommitted);
            assert!(retry.snapshot.head().await.unwrap().is_none());
            assert_eq!(retry.snapshot.checkpoints().await.unwrap().len(), 2);
        }
    }

    #[tokio::test]
    async fn public_import_reports_ambiguous_headless_success_without_changing_legacy_results() {
        let home = tempfile::tempdir().unwrap();
        let local = std::sync::Arc::new(
            crate::test_support::local_backend_builder(home.path())
                .build()
                .unwrap(),
        );
        let mut files = Vec::new();
        for id in [81, 82] {
            let artifact = home.path().join(format!("artifact-{id}"));
            write_grouped_archive_fixture(&artifact, &grouped_archive_manifest(id, None));
            let archive = home.path().join(format!("archive-{id}.msb"));
            save_snapshot(
                &local,
                artifact.to_str().unwrap(),
                &archive,
                SaveOpts::default(),
            )
            .await
            .unwrap();
            files.push(archive);
        }
        let legacy = load_snapshots(
            &local,
            &files,
            LoadOpts {
                group: Some("legacy".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(legacy.iter().all(|handle| handle.head_update().is_none()));
        files.reverse();
        {
            use crate::Context as _;
            let result = local.snapshots().load("branches", &files).await.unwrap();
            assert_eq!(result.checkpoints.len(), 2);
            assert_eq!(result.added.len(), 2);
            assert!(result.head_update.head.is_none());
            assert!(result.head_update.previous.is_none());
            assert_eq!(
                result.head_update.reason,
                crate::HeadUpdateReason::AmbiguousCandidates
            );
            assert!(!result.head_update.changed);
            assert!(result.snapshot.head().await.unwrap().is_none());
            assert!(
                result.snapshot.checkpoint().await.is_err(),
                "import must not bind a source"
            );
            assert!(
                local
                    .snapshots()
                    .load_with("forced", &files, |load| load.set_head())
                    .await
                    .is_err()
            );
            assert!(local.snapshots().get("forced").await.is_err());
        }
    }

    #[tokio::test]
    async fn with_parents_prefers_group_members_when_global_identities_repeat() {
        let home = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend_builder(home.path())
            .build()
            .unwrap();
        let parent = grouped_archive_manifest(1, None);
        let mut child = grouped_archive_manifest(2, Some(&parent));
        child.state = parent.state.clone();
        for name in ["first", "second"] {
            let group = super::super::group::ensure(&local.snapshots_dir(), Some(name))
                .await
                .unwrap();
            let stage = tempfile::tempdir().unwrap();
            for manifest in [&parent, &child] {
                write_grouped_archive_fixture(
                    &stage.path().join(manifest.snapshot_id.as_str()),
                    manifest,
                );
            }
            let aliases = BTreeMap::from([
                (parent.snapshot_id.to_string(), "base".into()),
                (child.snapshot_id.to_string(), "child".into()),
            ]);
            super::super::group::publish(&group, stage.path(), &aliases, &child.snapshot_id, false)
                .await
                .unwrap();
        }
        store::reindex_dir(&local, &local.snapshots_dir())
            .await
            .unwrap();
        assert!(
            store::lookup_by_digest(&local, parent.snapshot_id.as_str())
                .await
                .is_err()
        );
        let archive = home.path().join("group.msb");
        save_snapshot(
            &local,
            "first:child",
            &archive,
            SaveOpts {
                with_parents: true,
                plain_tar: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        // Store the common layer once, as permitted by the portable archive format.
        let bytes = std::fs::read(&archive).unwrap();
        let mut source = tar::Archive::new(bytes.as_slice());
        let mut builder = tar::Builder::new(Vec::new());
        let mut paths = HashSet::new();
        for entry in source.entries().unwrap() {
            let mut entry = entry.unwrap();
            let path = entry.path().unwrap().into_owned();
            if !paths.insert(path.clone()) {
                continue;
            }
            let mut header = entry.header().clone();
            if path == Path::new("archive.json") {
                let mut inventory: ArchiveInventory = serde_json::from_reader(entry).unwrap();
                inventory.entries.dedup_by(|a, b| a.path == b.path);
                inventory.limits = ArchiveLimits {
                    entry_count: inventory.entries.len() as u64,
                    encoded_bytes: inventory
                        .entries
                        .iter()
                        .map(|entry| entry.encoded_size)
                        .sum(),
                    apparent_bytes: inventory
                        .entries
                        .iter()
                        .map(|entry| entry.apparent_size)
                        .sum(),
                };
                let bytes = serde_json::to_vec(&inventory).unwrap();
                header.set_size(bytes.len() as u64);
                header.set_cksum();
                builder
                    .append_data(&mut header, path, bytes.as_slice())
                    .unwrap();
            } else {
                builder.append_data(&mut header, path, &mut entry).unwrap();
            }
        }
        std::fs::write(&archive, builder.into_inner().unwrap()).unwrap();

        let extracted_bytes: u64 = tar::Archive::new(std::fs::File::open(&archive).unwrap())
            .entries()
            .unwrap()
            .map(|entry| entry.unwrap().size())
            .sum();
        let installed_bytes = extracted_bytes + 4096;

        let error = load_snapshot_with_options(
            &local,
            &archive,
            LoadOpts {
                group: Some("over-budget".into()),
                ..Default::default()
            }
            .maximum_disk_bytes(installed_bytes - 1),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("maximum disk size"), "{error}");
        assert!(!local.snapshots_dir().join("over-budget").exists());

        let loaded = load_snapshot_with_options(
            &local,
            &archive,
            LoadOpts::default().maximum_disk_bytes(installed_bytes),
        )
        .await
        .unwrap();
        let loaded_group = loaded.group().unwrap();
        assert_eq!(
            store::get_handle(&local, &format!("{loaded_group}:base"))
                .await
                .unwrap()
                .id(),
            parent.snapshot_id.as_str()
        );
        assert_eq!(
            store::get_handle(&local, &format!("{loaded_group}:child"))
                .await
                .unwrap()
                .id(),
            child.snapshot_id.as_str()
        );
    }

    #[tokio::test]
    async fn imports_encrypted_snapshot_exported_by_released_v0_8_5() {
        let root = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend_builder(root.path().join("home"))
            .build()
            .unwrap();
        let archive = root.path().join("backup.msb");
        let identity = root.path().join("identity");
        std::fs::write(
            &archive,
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/snapshot/age-0.11-v0.8.5.msb"
            )),
        )
        .unwrap();
        std::fs::write(
            &identity,
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/snapshot/age-0.11-test-identity.txt"
            )),
        )
        .unwrap();

        let imported = load_encrypted(&local, &[archive], LoadOpts::default(), &identity)
            .await
            .unwrap();

        assert_eq!(
            imported.heads[0].id(),
            "snap_cff36b990ffae0327ed0ae84c6418d05"
        );
    }

    #[tokio::test]
    async fn encrypted_batch_authenticates_all_inputs_before_publication() {
        use age::secrecy::ExposeSecret;
        let root = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend_builder(root.path().join("home"))
            .build()
            .unwrap();
        #[allow(deprecated)]
        let identity = age::x25519::Identity::generate();
        let identity_path = root.path().join("identity");
        std::fs::write(&identity_path, identity.to_string().expose_secret()).unwrap();
        let manifest = grouped_archive_manifest(17, None);
        let artifact = root.path().join("source");
        write_grouped_archive_fixture(&artifact, &manifest);
        let archive = root.path().join("backup.msb");
        for plain_tar in [false, true] {
            save_archive(
                &local,
                artifact.to_str().unwrap(),
                &archive,
                SaveOpts {
                    plain_tar,
                    ..Default::default()
                },
                None,
                Some(&[identity.to_public().to_string()]),
            )
            .await
            .unwrap();
            let bytes = std::fs::read(&archive).unwrap();
            assert!(bytes.starts_with(b"age-encryption.org/v1\n"));
            let truncated = root.path().join("truncated.msb");
            std::fs::write(&truncated, &bytes[..bytes.len() - 1]).unwrap();
            let group = format!("restored-{plain_tar}");
            let opts = LoadOpts {
                group: Some(group.clone()),
                ..Default::default()
            };
            assert!(
                load_encrypted(
                    &local,
                    &[archive.clone(), truncated],
                    opts.clone(),
                    &identity_path
                )
                .await
                .is_err()
            );
            assert!(!local.snapshots_dir().join(group).exists());
            let imported = load_encrypted(&local, slice::from_ref(&archive), opts, &identity_path)
                .await
                .unwrap();
            assert_eq!(imported.heads[0].id(), manifest.snapshot_id.as_str());
        }
    }

    #[tokio::test]
    async fn legacy_suggested_name_that_is_not_a_group_alias_does_not_block_import() {
        let home = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend_builder(home.path())
            .build()
            .unwrap();
        let manifest = grouped_archive_manifest(1, None);
        let artifact = home.path().join("legacy name with spaces");
        write_grouped_archive_fixture(&artifact, &manifest);
        let archive = home.path().join("legacy.msb");
        save_snapshot(
            &local,
            artifact.to_str().unwrap(),
            &archive,
            SaveOpts::default(),
        )
        .await
        .unwrap();
        let loaded = load_snapshot(&local, &archive, None).await.unwrap();
        assert_eq!(loaded.id(), manifest.snapshot_id.as_str());
        assert!(loaded.group().is_some());
    }

    #[tokio::test]
    async fn cache_target_accepts_json_with_reordered_keys() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source.json");
        let target = directory.path().join("target.json");
        tokio::fs::write(
            &source,
            r#"{"config":{"labels":{"a":"1","b":"2","c":"3"}},"layers":[]}"#,
        )
        .await
        .unwrap();
        tokio::fs::write(
            &target,
            r#"{"layers":[],"config":{"labels":{"c":"3","a":"1","b":"2"}}}"#,
        )
        .await
        .unwrap();

        ensure_cache_target_compatible(&source, &target)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn cache_target_rejects_json_with_duplicate_keys() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source.json");
        let target = directory.path().join("target.json");
        tokio::fs::write(&source, r#"{"manifest_digest":"expected"}"#)
            .await
            .unwrap();
        tokio::fs::write(
            &target,
            r#"{"manifest_digest":"wrong","manifest_digest":"expected"}"#,
        )
        .await
        .unwrap();

        assert!(
            ensure_cache_target_compatible(&source, &target)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn cache_target_rejects_json_with_different_values() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source.json");
        let target = directory.path().join("target.json");
        tokio::fs::write(&source, r#"{"labels":{"a":"1","b":"2"}}"#)
            .await
            .unwrap();
        tokio::fs::write(&target, r#"{"labels":{"b":"2","a":"changed"}}"#)
            .await
            .unwrap();

        let error = ensure_cache_target_compatible(&source, &target)
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("cache target already exists with different content")
        );
    }

    #[tokio::test]
    async fn cache_target_rejects_non_json_with_different_bytes() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source.erofs");
        let target = directory.path().join("target.erofs");
        tokio::fs::write(&source, br#"{"a":1,"b":2}"#)
            .await
            .unwrap();
        tokio::fs::write(&target, br#"{"b":2,"a":1}"#)
            .await
            .unwrap();

        assert!(
            ensure_cache_target_compatible(&source, &target)
                .await
                .is_err()
        );
    }

    #[test]
    fn digest_hex_rejects_uppercase_identity() {
        let uppercase = format!("sha256:{}", "A".repeat(64));
        assert!(digest_hex(&uppercase).is_err());
    }

    #[test]
    fn cached_platform_manifest_accepts_parent_index_digest() {
        let index_digest = format!("sha256:{}", "a".repeat(64));
        let raw_config_json = "{}".to_string();
        let config_digest = format!(
            "sha256:{}",
            hex::encode(Sha256::digest(raw_config_json.as_bytes()))
        );
        let manifest = Manifest {
            schema: SCHEMA.into(),
            snapshot_id: SnapshotId::new("snap_00000000000000000000000000000001").unwrap(),
            scope: SnapshotScope::Disk,
            state: SnapshotState::File(FileSnapshotState {
                disk_format: SnapshotFormat::Raw,
                filesystem: "ext4".into(),
                virtual_size: 0,
                head: DiskLayerId::new("layer_00000000000000000000000000000001").unwrap(),
                layers: Vec::new(),
            }),
            capture: SnapshotCapture {
                created_at: "2026-09-02T00:00:00Z".into(),
                source_lineage: None,
                source_checkpoint: None,
                consistency: SnapshotConsistency::CrashConsistent,
            },
            image: ImageRef {
                reference: "docker.io/library/alpine:latest".into(),
                manifest_digest: index_digest.clone(),
            },
            root_disk: SnapshotRootDisk::Managed,
            parent: None,
            extensions: BTreeMap::new(),
            requires: Vec::new(),
        };
        let metadata = microsandbox_image::CachedImageMetadata {
            manifest_digest: index_digest,
            config_digest,
            raw_manifest_json: r#"{"schemaVersion":2,"layers":[]}"#.into(),
            raw_config_json,
            config: microsandbox_image::ImageConfig::default(),
            layers: Vec::new(),
        };

        validate_cached_metadata(&manifest, &metadata).unwrap();
    }

    #[tokio::test]
    async fn flat_archive_bundles_offline_config_without_layered_materialization() {
        let directory = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend_builder(directory.path().join("source"))
            .build()
            .unwrap();
        let destination = Arc::new(
            crate::test_support::local_backend_builder(directory.path().join("destination"))
                .build()
                .unwrap(),
        );
        let mut manifest = grouped_archive_manifest(31, None);
        manifest.root_disk = SnapshotRootDisk::Flat;
        let image_ref = manifest.image.reference.parse().unwrap();
        let digest = manifest.image.manifest_digest.parse().unwrap();
        let raw_config_json = "{}".to_string();
        let metadata = microsandbox_image::CachedImageMetadata {
            manifest_digest: manifest.image.manifest_digest.clone(),
            config_digest: format!(
                "sha256:{}",
                hex::encode(Sha256::digest(raw_config_json.as_bytes()))
            ),
            raw_manifest_json: r#"{"schemaVersion":2,"layers":[]}"#.into(),
            raw_config_json,
            config: microsandbox_image::ImageConfig::default(),
            layers: Vec::new(),
        };
        let isolated = directory.path().join("source-isolated-cache");
        let cache = microsandbox_image::GlobalCache::new_async(&isolated)
            .await
            .unwrap();
        cache
            .write_image_metadata_async(&image_ref, &metadata)
            .await
            .unwrap();
        assert!(
            expected_cache_files(
                &cache,
                &image_ref,
                &metadata,
                &digest,
                SnapshotRootDisk::Managed
            )
            .is_err(),
            "a managed root must still require its complete layered base"
        );
        let artifact = local.snapshots_dir().join("flat-snapshot");
        write_grouped_archive_fixture(&artifact, &manifest);
        super::super::cache_binding::write(&artifact, &manifest.digest().unwrap(), &isolated)
            .unwrap();
        let archive = directory.path().join("flat.msb");
        save_snapshot(
            &local,
            artifact.to_str().unwrap(),
            &archive,
            SaveOpts {
                with_image: true,
                plain_tar: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let mut exported = tar::Archive::new(std::fs::File::open(&archive).unwrap());
        for entry in exported.entries().unwrap() {
            let entry = entry.unwrap();
            assert_ne!(
                entry.path().unwrap().file_name().unwrap(),
                super::super::cache_binding::FILENAME
            );
        }
        let loaded = load_snapshot(&destination, &archive, None).await.unwrap();
        let mut sibling = manifest.clone();
        sibling.snapshot_id = SnapshotId::new("snap_00000000000000000000000000000023").unwrap();
        let sibling_path = local.snapshots_dir().join("sibling-snapshot");
        write_grouped_archive_fixture(&sibling_path, &sibling);
        super::super::cache_binding::write(&sibling_path, &sibling.digest().unwrap(), &isolated)
            .unwrap();
        let sibling_archive = directory.path().join("sibling.msb");
        save_snapshot(
            &local,
            sibling_path.to_str().unwrap(),
            &sibling_archive,
            SaveOpts {
                with_image: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let result = load_snapshots(
            &destination,
            &[archive, sibling_archive],
            LoadOpts {
                group: Some("ambiguous".into()),
                set_head: true,
                ..Default::default()
            },
        )
        .await;
        let Err(MicrosandboxError::SnapshotImport(error)) = result else {
            panic!("expected an ambiguous head to prevent import");
        };
        assert_eq!(error.outcome, crate::SnapshotImportOutcome::NotCommitted);
        assert!(error.detail.contains("head"), "{error}");
        assert!(
            !super::super::cache_binding::has_bundle(
                &destination.cache_dir(),
                &sibling.digest().unwrap()
            )
            .unwrap(),
            "the rejected batch must not authorize offline use of its uncommitted member"
        );
        assert_eq!(
            store::open_snapshot_leased(&destination, loaded.path().to_str().unwrap())
                .await
                .unwrap()
                .manifest()
                .root_disk,
            SnapshotRootDisk::Flat
        );
        let imported = microsandbox_image::GlobalCache::new_async(&destination.cache_dir())
            .await
            .unwrap();
        assert_eq!(
            imported
                .read_image_metadata_async(&image_ref)
                .await
                .unwrap()
                .unwrap()
                .manifest_digest,
            metadata.manifest_digest
        );
        assert!(!imported.fsmeta_erofs_path(&digest).exists());
        assert!(!imported.vmdk_path(&digest).exists());
        let mut restore = crate::SandboxConfig::default();
        restore.spec.pull_policy = crate::sandbox::PullPolicy::Never;
        destination
            .prepare_local_restore(
                destination.clone(),
                &mut restore,
                crate::SnapshotReference::path(loaded.path().to_string_lossy()),
            )
            .await
            .unwrap();
        assert!(restore.snapshot_has_bundled_image);
        assert_eq!(
            restore.manifest_digest(),
            Some(metadata.manifest_digest.as_str())
        );
        let key = image_ref.clone();
        let resolved = microsandbox_image::Registry::pull_snapshot_cached_allow_restricted(
            &imported,
            std::slice::from_ref(&key),
            &digest,
            microsandbox_image::RootfsMaterialization::Flat,
        )
        .await
        .unwrap();
        assert!(resolved.is_some());
        assert!(
            microsandbox_image::Registry::pull_snapshot_cached(
                &imported,
                &[key],
                &digest,
                microsandbox_image::RootfsMaterialization::Flat,
            )
            .await
            .unwrap()
            .is_none()
        );

        // A purported complete cache may not smuggle a truncated layered payload through
        // the metadata-only exception. The remaining layered closure is still required.
        std::fs::write(imported.fsmeta_erofs_path(&digest), b"incomplete").unwrap();
        assert!(
            expected_cache_files(
                &imported,
                &image_ref,
                &metadata,
                &digest,
                SnapshotRootDisk::Flat
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn supplied_snapshot_sidecar_cannot_select_another_tenants_private_cache() {
        let directory = tempfile::tempdir().unwrap();
        let local = Arc::new(
            crate::test_support::local_backend_builder(directory.path().join("home"))
                .build()
                .unwrap(),
        );
        let victim_cache_dir = directory.path().join("orgs/victim/cache");
        let victim_cache = microsandbox_image::GlobalCache::new_async(&victim_cache_dir)
            .await
            .unwrap();
        let mut manifest = grouped_archive_manifest(33, None);
        manifest.root_disk = SnapshotRootDisk::Flat;
        let image_ref: microsandbox_image::Reference = manifest.image.reference.parse().unwrap();
        let raw_config_json = "{}".to_string();
        let metadata = microsandbox_image::CachedImageMetadata {
            manifest_digest: manifest.image.manifest_digest.clone(),
            config_digest: format!(
                "sha256:{}",
                hex::encode(Sha256::digest(raw_config_json.as_bytes()))
            ),
            raw_manifest_json: r#"{"schemaVersion":2,"layers":[]}"#.into(),
            raw_config_json,
            config: microsandbox_image::ImageConfig::default(),
            layers: Vec::new(),
        };
        victim_cache
            .write_image_metadata_with_provenance_async(
                &image_ref,
                &metadata,
                microsandbox_image::CacheAuthProvenance::Authenticated,
            )
            .await
            .unwrap();

        // 1. An externally supplied snapshot directory carrying a crafted `image-cache.json`
        //    must never nominate another tenant's cache via restore, path-set launch, or export.
        let external = directory.path().join("attacker-supplied-snapshot");
        write_grouped_archive_fixture(&external, &manifest);
        let descriptor_digest = manifest.digest().unwrap();
        let forged_sidecar = serde_json::json!({
            "descriptor_digest": descriptor_digest,
            "cache_dir": victim_cache_dir,
        });
        std::fs::write(
            external.join(super::super::cache_binding::FILENAME),
            serde_json::to_vec(&forged_sidecar).unwrap(),
        )
        .unwrap();

        let mut direct_restore = crate::SandboxConfig::default();
        local
            .prepare_local_restore(
                local.clone(),
                &mut direct_restore,
                crate::SnapshotReference::path(external.to_string_lossy()),
            )
            .await
            .unwrap();
        assert_eq!(direct_restore.image_cache_dir, None);

        let mut path_set_restore = crate::SandboxConfig::default();
        launch::prepare(
            local.clone(),
            &mut path_set_restore,
            vec![external.clone()],
            None,
        )
        .await
        .unwrap();
        assert_eq!(path_set_restore.image_cache_dir, None);

        let exported = directory.path().join("stolen.msb");
        let export_err = save_snapshot(
            &local,
            external.to_str().unwrap(),
            &exported,
            SaveOpts {
                with_image: true,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(
            export_err.to_string().contains("missing from cache"),
            "unexpected export error: {export_err}"
        );

        // 2. Even inside `snapshots_dir`, a forged sidecar without a host-written receipt in
        //    `victim_cache/snapshot-bindings/` must be rejected.
        let managed = local.snapshots_dir().join("forged-managed-snapshot");
        write_grouped_archive_fixture(&managed, &manifest);
        std::fs::write(
            managed.join(super::super::cache_binding::FILENAME),
            serde_json::to_vec(&forged_sidecar).unwrap(),
        )
        .unwrap();

        let mut managed_restore = crate::SandboxConfig::default();
        let err = local
            .prepare_local_restore(
                local.clone(),
                &mut managed_restore,
                crate::SnapshotReference::path(managed.to_string_lossy()),
            )
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("invalid local image cache binding"),
            "unexpected managed error: {err}"
        );

        let mut managed_path_set = crate::SandboxConfig::default();
        let err = launch::prepare(
            local.clone(),
            &mut managed_path_set,
            vec![managed.clone()],
            None,
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("invalid local image cache binding"),
            "unexpected managed path-set error: {err}"
        );

        // 3. A host-created custom `dest_dir` snapshot (outside `snapshots_dir`) with a valid
        //    host-written binding receipt in its cache still exports `--with-image` cleanly.
        let mut custom_manifest = manifest.clone();
        custom_manifest.snapshot_id =
            SnapshotId::new("snap_00000000000000000000000000000034").unwrap();
        let custom_digest = custom_manifest.digest().unwrap();
        let custom_dest = directory.path().join("custom-dest-snapshot");
        write_grouped_archive_fixture(&custom_dest, &custom_manifest);
        super::super::cache_binding::write(&custom_dest, &custom_digest, &victim_cache_dir)
            .unwrap();
        let custom_exported = directory.path().join("custom-dest.msb");
        save_snapshot(
            &local,
            custom_dest.to_str().unwrap(),
            &custom_exported,
            SaveOpts {
                with_image: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(custom_exported.is_file());
    }

    #[tokio::test]
    async fn conflicting_bundle_leaves_existing_cache_files_untouched() {
        let directory = tempfile::tempdir().unwrap();
        let staged_root = directory.path().join("staged");
        let cache_root = directory.path().join("cache");
        let staged = microsandbox_image::GlobalCache::new(&staged_root).unwrap();
        let cache = microsandbox_image::GlobalCache::new(&cache_root).unwrap();
        let manifest = grouped_archive_manifest(33, None);
        let reference = manifest.image.reference.parse().unwrap();
        let digest = manifest.image.manifest_digest.parse().unwrap();
        let diff_id: microsandbox_image::Digest =
            format!("sha256:{}", "b".repeat(64)).parse().unwrap();
        let raw_config_json = "{}".to_string();
        let metadata = microsandbox_image::CachedImageMetadata {
            manifest_digest: manifest.image.manifest_digest.clone(),
            config_digest: format!(
                "sha256:{}",
                hex::encode(Sha256::digest(raw_config_json.as_bytes()))
            ),
            raw_manifest_json: r#"{"schemaVersion":2,"layers":[]}"#.into(),
            raw_config_json,
            config: microsandbox_image::ImageConfig::default(),
            layers: vec![microsandbox_image::CachedLayerMetadata {
                digest: format!("sha256:{}", "c".repeat(64)),
                diff_id: diff_id.to_string(),
                media_type: None,
                size_bytes: None,
            }],
        };
        let mut conflicting = metadata.clone();
        conflicting.manifest_digest = format!("sha256:{}", "d".repeat(64));
        staged
            .write_image_metadata_async(&reference, &metadata)
            .await
            .unwrap();
        cache
            .write_image_metadata_async(&reference, &conflicting)
            .await
            .unwrap();

        let tree = microsandbox_image::tree::FileTree::new();
        let fsmeta = staged.fsmeta_erofs_path(&digest);
        let layer = staged.layer_erofs_path(&diff_id);
        microsandbox_image::erofs::write_erofs(&tree, &fsmeta).unwrap();
        microsandbox_image::erofs::write_erofs(&tree, &layer).unwrap();
        // Staged VMDKs are opaque to import and never copied as-is.
        std::fs::write(staged.vmdk_path(&digest), b"exporter's descriptor").unwrap();

        let existing_vmdk = cache.vmdk_path(&digest);
        let existing_layer = cache.layer_erofs_path(&diff_id);
        let existing_metadata = cache.image_metadata_path(&reference);
        std::fs::copy(&layer, &existing_layer).unwrap();
        std::fs::write(&existing_vmdk, b"existing descriptor must survive").unwrap();
        let before = [&existing_vmdk, &existing_layer, &existing_metadata]
            .map(|path| std::fs::read(path).unwrap());

        let error = install_staged_cache(&staged_root, &cache_root, &manifest)
            .await
            .err()
            .expect("conflicting metadata must reject the bundle");
        assert!(
            error
                .to_string()
                .contains("cache target already exists with different content")
        );
        assert!(!cache.fsmeta_erofs_path(&digest).exists());
        assert_eq!(
            [existing_vmdk, existing_layer, existing_metadata]
                .map(|path| std::fs::read(path).unwrap()),
            before
        );
    }

    #[tokio::test]
    async fn with_image_archive_strips_auth_provenance_and_materializes_into_isolated_cache() {
        let directory = tempfile::tempdir().unwrap();
        let source = crate::test_support::local_backend_builder(directory.path().join("source"))
            .build()
            .unwrap();
        let destination =
            crate::test_support::local_backend_builder(directory.path().join("destination"))
                .build()
                .unwrap();
        let mut manifest = grouped_archive_manifest(32, None);
        manifest.root_disk = SnapshotRootDisk::Flat;
        let image_ref: microsandbox_image::Reference = manifest.image.reference.parse().unwrap();
        let raw_config_json = "{}".to_string();
        let metadata = microsandbox_image::CachedImageMetadata {
            manifest_digest: manifest.image.manifest_digest.clone(),
            config_digest: format!(
                "sha256:{}",
                hex::encode(Sha256::digest(raw_config_json.as_bytes()))
            ),
            raw_manifest_json: r#"{"schemaVersion":2,"layers":[]}"#.into(),
            raw_config_json,
            config: microsandbox_image::ImageConfig::default(),
            layers: Vec::new(),
        };
        let source_cache = microsandbox_image::GlobalCache::new_async(&source.cache_dir())
            .await
            .unwrap();
        source_cache
            .write_image_metadata_with_provenance_async(
                &image_ref,
                &metadata,
                microsandbox_image::CacheAuthProvenance::Authenticated,
            )
            .await
            .unwrap();

        let artifact = directory.path().join("private-flat-snapshot");
        write_grouped_archive_fixture(&artifact, &manifest);
        let archive = directory.path().join("private-flat.msb");
        save_snapshot(
            &source,
            artifact.to_str().unwrap(),
            &archive,
            SaveOpts {
                with_image: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let child_stage = directory.path().join("child-stage");
        std::fs::create_dir_all(&child_stage).unwrap();
        let isolated_cache_dir = directory.path().join("orgs/tenant-a/cache");
        let restored = destination
            .materialize_archive_for_child(
                &archive,
                &crate::context::local::creation::CreationStorage::for_test(&child_stage),
                false,
                None,
                &Default::default(),
                Default::default(),
                Some(&isolated_cache_dir),
            )
            .await
            .unwrap();
        assert!(restored.bundled_image);

        // Bundled image must land only in the isolated cache directory with Unknown provenance.
        let isolated_cache = microsandbox_image::GlobalCache::new_async(&isolated_cache_dir)
            .await
            .unwrap();
        let installed = isolated_cache
            .read_image_metadata_async(&image_ref)
            .await
            .unwrap()
            .expect("bundled image metadata installed into isolated cache");
        assert_eq!(installed.manifest_digest, metadata.manifest_digest);
        let metadata_bytes = std::fs::read(isolated_cache.image_metadata_path(&image_ref)).unwrap();
        assert!(
            serde_json::from_slice::<serde_json::Value>(&metadata_bytes)
                .unwrap()
                .get("pull_auth")
                .is_none()
        );

        let shared_cache = microsandbox_image::GlobalCache::new_async(&destination.cache_dir())
            .await
            .unwrap();
        assert!(
            shared_cache
                .read_image_metadata_async(&image_ref)
                .await
                .unwrap()
                .is_none(),
            "isolated archive materialization must not populate the shared cache"
        );
    }

    #[test]
    fn released_archive_entry_without_transport_integrity_stays_canonical() {
        let released = br#"{"path":"files/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/upper.ext4","owner_snapshot":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","kind":"file-payload","included":true,"encoded_size":5,"apparent_size":5,"integrity":null}"#;

        let entry: ReleasedArchiveEntry = serde_json::from_slice(released).unwrap();
        assert_eq!(entry.transport_integrity, None);
        assert_eq!(serde_json::to_vec(&entry).unwrap(), released);
    }

    #[test]
    fn archive_paths_always_use_portable_separators() {
        let path = PathBuf::from("layers").join("layer_00000000000000000000000000000001.raw");

        assert_eq!(
            portable_archive_path(&path).unwrap(),
            "layers/layer_00000000000000000000000000000001.raw"
        );
    }

    #[tokio::test]
    async fn replace_archive_overwrites_existing_destination() {
        let directory = tempfile::tempdir().unwrap();
        let temp_out = directory.path().join("bundle.tar.zst.tmp");
        let out = directory.path().join("bundle.tar.zst");
        std::fs::write(&temp_out, b"new archive").unwrap();
        std::fs::write(&out, b"old archive").unwrap();

        replace_archive(&temp_out, &out).await.unwrap();

        assert_eq!(std::fs::read(&out).unwrap(), b"new archive");
        assert!(!temp_out.exists());
    }

    fn direct_disk_manifest(snapshot_id: &SnapshotId, size: u64) -> Manifest {
        let layer_id = DiskLayerId::new("layer_00000000000000000000000000000001").unwrap();
        Manifest {
            schema: SCHEMA.into(),
            snapshot_id: snapshot_id.clone(),
            scope: SnapshotScope::Disk,
            state: SnapshotState::File(FileSnapshotState {
                disk_format: SnapshotFormat::Raw,
                filesystem: "ext4".into(),
                virtual_size: size,
                head: layer_id.clone(),
                layers: vec![DiskLayer {
                    layer_id,
                    format: SnapshotFormat::Raw,
                    virtual_size: size,
                    backing: None,
                    payload: LayerPayload {
                        file_kind: LayerFileKind::Regular,
                        integrity: None,
                    },
                }],
            }),
            capture: SnapshotCapture {
                created_at: "2026-08-29T00:00:00Z".into(),
                source_lineage: Some("test-box".into()),
                source_checkpoint: None,
                consistency: SnapshotConsistency::CrashConsistent,
            },
            image: ImageRef {
                reference: "docker.io/library/alpine:3.20".into(),
                manifest_digest:
                    "sha256:0000000000000000000000000000000000000000000000000000000000000001".into(),
            },
            root_disk: SnapshotRootDisk::Managed,
            parent: None,
            extensions: BTreeMap::new(),
            requires: Vec::new(),
        }
    }

    #[tokio::test]
    async fn direct_archive_capture_and_child_restore_do_not_install_snapshot_artifacts() {
        let directory = tempfile::tempdir().unwrap();
        let home = directory.path().join("home");
        let source = directory.path().join("upper.ext4");
        let child_stage = directory.path().join("child");
        let mut payload = b"direct archive payload".to_vec();
        // A dense member larger than read-ahead; disk geometry stays sector aligned.
        payload.resize(3 * 1024 * 1024, 0x5a);
        std::fs::write(&source, &payload).unwrap();

        let snapshot_id = SnapshotId::new("snap_00000000000000000000000000000001").unwrap();
        let manifest = direct_disk_manifest(&snapshot_id, payload.len() as u64);
        let local = crate::test_support::local_backend_builder(&home)
            .build()
            .unwrap();

        // The suffix is only a user-facing convention, never the encoding discriminator.
        // Exercise compressed and plain tar under both conventional and misleading names.
        for plain_tar in [false, true] {
            let archive_dir = directory.path().join(plain_tar.to_string());
            std::fs::create_dir(&archive_dir).unwrap();
            for name in [
                "snapshot.msb",
                "snapshot.tar.zst",
                "snapshot.tar",
                "snapshot",
            ] {
                let archive = archive_dir.join(name);
                save_direct_file_snapshot(
                    &manifest,
                    &BTreeMap::new(),
                    "test-snapshot",
                    std::slice::from_ref(&source),
                    None,
                    &archive,
                    plain_tar,
                    false,
                )
                .await
                .unwrap();
                let child_stage = child_stage.join(format!("{plain_tar}-{name}"));
                if plain_tar {
                    let mut transport = tar::Archive::new(std::fs::File::open(&archive).unwrap());
                    let mut large_dense_member = false;
                    for entry in transport.entries().unwrap() {
                        let entry = entry.unwrap();
                        if entry.path().unwrap().starts_with("layers") {
                            assert!(entry.header().entry_type().is_file());
                            assert!(entry.header().entry_size().unwrap() > 1024 * 1024);
                            large_dense_member = true;
                        }
                    }
                    assert!(
                        large_dense_member,
                        "fixture must exercise seeking over a large dense payload"
                    );
                }

                let mut inspected = crate::SandboxConfig::default();
                inspected.apply_archive_metadata(&archive).await.unwrap();

                assert_eq!(
                    inspected.snapshot_parent.as_deref(),
                    Some(snapshot_id.as_str())
                );
                assert_eq!(
                    inspected.manifest_digest.as_deref(),
                    Some(manifest.image.manifest_digest.as_str())
                );
                assert!(
                    !child_stage.exists(),
                    "metadata preparation must not extract payloads"
                );
                assert!(!home.join("snapshots").join(snapshot_id.as_str()).exists());

                let restored = materialize_archive_for_child(&local, &archive, &child_stage, false)
                    .await
                    .unwrap();
                assert_eq!(restored.manifest.snapshot_id, snapshot_id);
                assert_eq!(
                    inspected
                        .restore_resources
                        .archive_manifest
                        .unwrap()
                        .digest()
                        .unwrap(),
                    restored.manifest.digest().unwrap(),
                    "metadata and extraction must admit the same descriptor"
                );
                assert_eq!(
                    std::fs::read(child_stage.join("upper.ext4")).unwrap(),
                    payload
                );
                assert!(!child_stage.join(snapshot_id.as_str()).exists());
                #[cfg(windows)]
                assert!(!child_stage.join(".msb-leases").exists());
                assert!(!home.join("snapshots").join(snapshot_id.as_str()).exists());
            }
        }
    }

    #[tokio::test]
    async fn metadata_reader_rejects_malformed_members_in_both_encodings() {
        use tokio::io::AsyncWriteExt;

        let snapshot_id = SnapshotId::new("snap_00000000000000000000000000000004").unwrap();
        let payload = vec![0x5a; 3 * 1024 * 1024 + 17];
        let manifest = direct_disk_manifest(&snapshot_id, payload.len() as u64);
        let descriptor = manifest.to_canonical_bytes().unwrap();
        let descriptor_path = format!("snapshots/{snapshot_id}/snapshot.json");

        for case in [
            "valid",
            "truncated-payload",
            "truncated-header",
            "truncated-sparse-map",
            "duplicate-descriptor",
            "oversized-descriptor",
            "malformed-descriptor",
            "bad-checksum",
        ] {
            // Use the independent tar writer, rather than the archive implementation under test.
            let mut builder = tar::Builder::new(Vec::new());
            let mut header = tar::Header::new_gnu();
            header.set_mode(0o600);
            header.set_size(payload.len() as u64);
            header.set_cksum();
            builder
                .append_data(
                    &mut header,
                    "layers/layer_00000000000000000000000000000001.raw",
                    payload.as_slice(),
                )
                .unwrap();

            let metadata = if case == "oversized-descriptor" {
                vec![b' '; microsandbox_types::snapshot::MAX_DESCRIPTOR_BYTES + 1]
            } else if case == "malformed-descriptor" {
                b"{".to_vec()
            } else {
                descriptor.clone()
            };
            let copies = if case == "duplicate-descriptor" { 2 } else { 1 };

            for _ in 0..copies {
                let mut header = tar::Header::new_gnu();
                header.set_mode(0o600);
                header.set_size(metadata.len() as u64);
                header.set_cksum();
                builder
                    .append_data(&mut header, &descriptor_path, metadata.as_slice())
                    .unwrap();
            }

            builder.finish().unwrap();
            let mut bytes = builder.into_inner().unwrap();

            let expected = match case {
                "valid" => None,
                "truncated-payload" => {
                    bytes.truncate(512 + payload.len() / 2);
                    // Plain seeks and streaming decoders report this boundary differently.
                    Some("payload")
                }
                "truncated-header" => {
                    bytes.truncate(100);
                    Some("header")
                }
                "truncated-sparse-map" => {
                    let mut header = tar::Header::new_gnu();
                    header
                        .set_path("layers/layer_00000000000000000000000000000001.raw")
                        .unwrap();
                    header.set_mode(0o600);
                    header.set_entry_type(tar::EntryType::GNUSparse);
                    header.set_size(0);

                    let gnu = header.as_gnu_mut().unwrap();
                    gnu.realsize.copy_from_slice(b"00000010000\0");
                    gnu.isextended[0] = 1;

                    header.set_cksum();
                    bytes = header.as_bytes().to_vec();
                    Some("truncated inside a sparse map")
                }
                "duplicate-descriptor" => Some("duplicate entry"),
                "oversized-descriptor" => Some("metadata exceeds its size limit"),
                "malformed-descriptor" => Some("descriptor decoding"),
                "bad-checksum" => {
                    bytes[0] ^= 1;
                    Some("checksum")
                }
                _ => unreachable!(),
            };

            for compressed in [false, true] {
                let directory = tempfile::tempdir().unwrap();
                let archive = directory.path().join("snapshot.msnap");

                if compressed {
                    let file = tokio::fs::File::create(&archive).await.unwrap();
                    let mut encoder = ZstdEncoder::new(file);
                    encoder.write_all(&bytes).await.unwrap();
                    encoder.shutdown().await.unwrap();
                } else {
                    std::fs::write(&archive, &bytes).unwrap();
                }

                let mut config = crate::SandboxConfig::default();
                let result = config.apply_archive_metadata(&archive).await;

                if let Some(expected) = expected {
                    let error = result.expect_err(case).to_string();
                    let matched = match expected {
                        "payload" if compressed => error.contains("truncated"),
                        "payload" => error.contains("exceeds the remaining file length"),
                        "header" => error.contains("truncated"),
                        "descriptor decoding" => {
                            error.contains("final format:")
                                && error.contains("released flat format:")
                                && error.matches("EOF").count() == 2
                        }
                        _ => error.contains(expected),
                    };

                    assert!(matched, "{case}, compressed={compressed}: {error}");
                    assert!(config.restore_resources.archive_manifest.is_none());
                } else {
                    result.unwrap();
                    assert_eq!(
                        config.snapshot_parent.as_deref(),
                        Some(snapshot_id.as_str())
                    );
                    assert_eq!(
                        config
                            .restore_resources
                            .archive_manifest
                            .unwrap()
                            .digest()
                            .unwrap(),
                        manifest.digest().unwrap()
                    );
                }

                assert_eq!(
                    std::fs::read_dir(directory.path()).unwrap().count(),
                    1,
                    "inspection must leave only the input archive"
                );
            }
        }
    }

    #[tokio::test]
    async fn direct_archive_lifts_guest_clock_and_refuses_unknown_descriptor_requirements() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("upper.ext4");
        std::fs::write(&source, vec![0; 4096]).unwrap();
        let snapshot_id = SnapshotId::new("snap_00000000000000000000000000000001").unwrap();
        let local = crate::test_support::local_backend_builder(directory.path().join("home"))
            .build()
            .unwrap();
        let save_and_restore = |manifest: Manifest, name: &'static str| {
            let archive = directory.path().join(format!("{name}.msb"));
            let child_stage = directory.path().join(name);
            let source = source.clone();
            let local = &local;
            async move {
                save_direct_file_snapshot(
                    &manifest,
                    &BTreeMap::new(),
                    "test-snapshot",
                    std::slice::from_ref(&source),
                    None,
                    &archive,
                    false,
                    false,
                )
                .await
                .unwrap();
                materialize_archive_for_child(local, &archive, &child_stage, false).await
            }
        };

        let mut off = direct_disk_manifest(&snapshot_id, 4096);
        off.set_guest_clock(microsandbox_types::GuestClockPolicy::Off)
            .unwrap();
        // Released readers accept only these archive requirements; anything else must refuse.
        let released = [ARCHIVE_MEMBER_TRANSPORT_ALGORITHM, delta::REQUIREMENT];
        let requires = archive_requires(&off).unwrap();
        assert!(requires.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(
            requires
                .iter()
                .any(|value| !released.contains(&value.as_str()))
        );
        assert_eq!(
            archive_requires(&direct_disk_manifest(&snapshot_id, 4096)).unwrap(),
            vec![ARCHIVE_MEMBER_TRANSPORT_ALGORITHM.to_string()]
        );
        let restored = save_and_restore(off, "off").await.unwrap();
        assert_eq!(
            restored.manifest.guest_clock().unwrap(),
            microsandbox_types::GuestClockPolicy::Off
        );

        let mut future = direct_disk_manifest(&snapshot_id, 4096);
        future.extensions.insert(
            "microsandbox.future-extension".into(),
            serde_json::json!({}),
        );
        future.requires.push("microsandbox.future-extension".into());
        let Err(error) = save_and_restore(future, "future").await else {
            panic!("an unknown descriptor requirement must refuse the restore");
        };
        assert!(
            error.to_string().contains("microsandbox.future-extension"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn direct_archive_preserves_a_complete_raw_qcow_chain() {
        let directory = tempfile::tempdir().unwrap();
        let home = directory.path().join("home");
        let raw = directory.path().join("root.raw");
        let qcow = directory.path().join("head.qcow2");
        let archive = directory.path().join("snapshot.tar.zst");
        let child_stage = directory.path().join("child");
        std::fs::File::create(&raw)
            .unwrap()
            .set_len(16 * 1024 * 1024)
            .unwrap();
        microsandbox_image::checkpoint::create_qcow2_overlay(&qcow, 16 * 1024 * 1024, &raw, "raw")
            .await
            .unwrap();

        let snapshot_id = SnapshotId::new("snap_00000000000000000000000000000002").unwrap();
        let raw_id = DiskLayerId::new("layer_00000000000000000000000000000002").unwrap();
        let qcow_id = DiskLayerId::new("layer_00000000000000000000000000000003").unwrap();
        let manifest = Manifest {
            schema: SCHEMA.into(),
            snapshot_id: snapshot_id.clone(),
            scope: SnapshotScope::Disk,
            state: SnapshotState::File(FileSnapshotState {
                disk_format: SnapshotFormat::Qcow2,
                filesystem: "ext4".into(),
                virtual_size: 16 * 1024 * 1024,
                head: qcow_id.clone(),
                layers: vec![
                    DiskLayer {
                        layer_id: raw_id.clone(),
                        format: SnapshotFormat::Raw,
                        virtual_size: 16 * 1024 * 1024,
                        backing: None,
                        payload: LayerPayload {
                            file_kind: LayerFileKind::Regular,
                            integrity: None,
                        },
                    },
                    DiskLayer {
                        layer_id: qcow_id,
                        format: SnapshotFormat::Qcow2,
                        virtual_size: 16 * 1024 * 1024,
                        backing: Some(raw_id),
                        payload: LayerPayload {
                            file_kind: LayerFileKind::Regular,
                            integrity: None,
                        },
                    },
                ],
            }),
            capture: SnapshotCapture {
                created_at: "2026-08-29T00:00:00Z".into(),
                source_lineage: Some("test-box".into()),
                source_checkpoint: None,
                consistency: SnapshotConsistency::CrashConsistent,
            },
            image: ImageRef {
                reference: "docker.io/library/alpine:3.20".into(),
                manifest_digest:
                    "sha256:0000000000000000000000000000000000000000000000000000000000000001".into(),
            },
            root_disk: SnapshotRootDisk::Flat,
            parent: None,
            extensions: BTreeMap::new(),
            requires: Vec::new(),
        };
        let local = crate::test_support::local_backend_builder(&home)
            .build()
            .unwrap();

        save_direct_file_snapshot(
            &manifest,
            &BTreeMap::new(),
            "chained-snapshot",
            &[raw, qcow],
            None,
            &archive,
            false,
            false,
        )
        .await
        .unwrap();
        let restored = materialize_archive_for_child(&local, &archive, &child_stage, false)
            .await
            .unwrap();

        assert_eq!(restored.manifest.snapshot_id, snapshot_id);
        assert_eq!(restored.upper_layers.len(), 3);
        assert_eq!(restored.upper_layers[0].format, "raw");
        assert_eq!(restored.upper_layers[1].format, "qcow2");
        assert_eq!(restored.upper_layers[2].format, "qcow2");
        assert!(!child_stage.join(".archive-layers").exists());
        assert!(!home.join("snapshots").join(snapshot_id.as_str()).exists());
    }

    #[tokio::test]
    async fn checkpoint_archive_round_trips_without_an_installed_intermediate() {
        use std::io::{Seek, Write};

        use microsandbox_image::checkpoint::{ResourceDescriptor, ResourceTreatment};
        use microsandbox_protocol::core::Ready;

        let directory = tempfile::tempdir().unwrap();
        let home = directory.path().join("home");
        let source = directory.path().join("checkpoint-source");
        let archive = directory.path().join("checkpoint.tar.zst");
        let child_stage = directory.path().join("child");
        let store = LocalObjectStore::open(&source).unwrap();
        let memory_bytes = b"checkpoint-memory";
        let memory_object = store.put_bytes(memory_bytes).unwrap();
        let memory = MemoryManifest {
            schema: "microsandbox.memory/1".into(),
            architecture: std::env::consts::ARCH.into(),
            guest_page_size: 4096,
            topology_generation: 1,
            generation: 1,
            capture_mode: MemoryCaptureMode::Full,
            pause_generation: 11,
            extents: vec![MemoryExtent {
                start: 0,
                length: memory_bytes.len() as u64,
                content: MemoryExtentContent::Object(ContentRef {
                    object: memory_object,
                    object_offset: 0,
                }),
            }],
        };
        let memory_id = store
            .put_bytes(&memory.to_canonical_bytes().unwrap())
            .unwrap();
        let execution_id = store.put_bytes(b"execution").unwrap();
        let fs_state_bytes = virtio_fs_state(crate::test_support::DEFAULT_FS_STATE_LIMIT + 1);
        let fs_state = store.put_bytes(&fs_state_bytes).unwrap();
        let layers = source.join("layers");
        std::fs::create_dir(&layers).unwrap();
        let layer_id = "layer_00000000000000000000000000000001";
        let source_layer = layers.join(format!("{layer_id}.qcow2"));
        let mut layer_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&source_layer)
            .unwrap();
        microsandbox_utils::extent::mark_sparse(&layer_file).unwrap();
        layer_file.set_len(4 * 1024 * 1024).unwrap();
        layer_file.write_all(b"QFI\xfbcheckpoint-head").unwrap();
        // Thirty disjoint data runs require two extended GNU sparse-map blocks.
        for index in 1..30_u64 {
            layer_file
                .seek(std::io::SeekFrom::Start(index * 128 * 1024))
                .unwrap();
            layer_file.write_all(b"allocated-data").unwrap();
        }
        layer_file.sync_all().unwrap();

        for index in 0..30_u64 {
            let start = index * 128 * 1024 + 4096;
            let end = if index == 29 {
                4 * 1024 * 1024
            } else {
                (index + 1) * 128 * 1024
            };
            microsandbox_utils::extent::punch_hole_aligned(&layer_file, start, end - start)
                .unwrap();
        }
        layer_file.sync_all().unwrap();

        drop(layer_file);

        // The canonical checkpoint qcow member is one byte too long for the
        // fixed GNU header path field. It must retain sparse encoding even
        // when a GNU long-name record precedes the sparse header.
        let archive_layer_path =
            format!("checkpoints/snap_00000000000000000000000000000002/layers/{layer_id}.qcow2");
        assert_eq!(archive_layer_path.len(), 101);
        assert!(
            archive_encoded_size(&source_layer).await.unwrap() < 4 * 1024 * 1024,
            "test source must remain sparse"
        );
        let extents = ExtentMap::scan(&source_layer).unwrap().unwrap();
        assert!(
            extents.extents.len() > 25,
            "fixture must require chained extended sparse records"
        );

        let layer_integrity = sparse_file_integrity(&source_layer).unwrap();
        let disk = DiskGenerationManifest {
            schema: "microsandbox.disk-generation/1".into(),
            volume_id: "vol_test".into(),
            device_id: "vdb".into(),
            generation: 1,
            layers: vec![DiskLayerRef {
                file_size: std::fs::metadata(&source_layer).unwrap().len(),
                layer_id: layer_id.into(),
                format: "qcow2".into(),
                virtual_size: 4 * 1024 * 1024,
                predecessor: None,
                integrity_root: Some(layer_integrity.root),
            }],
            head: layer_id.into(),
            pause_generation: 11,
        };
        let disk_id = store
            .put_bytes(&disk.to_canonical_bytes().unwrap())
            .unwrap();
        let checkpoint = CheckpointManifest {
            schema: "microsandbox.checkpoint/1".into(),
            checkpoint_id: "checkpoint_archive".into(),
            capture_intent: CaptureIntent::FullSnapshot,
            geometry: microsandbox_image::checkpoint::CheckpointGeometry {
                vcpus: 1,
                max_vcpus: 1,
                memory_mib: 128,
                max_memory_mib: 128,
            },
            architecture: std::env::consts::ARCH.into(),
            pause_generation: 11,
            execution_state: execution_id,
            memory: memory_id,
            disks: vec![disk_id],
            devices: vec![DeviceStateRef {
                device_type: 26,
                device_id: "fs0".into(),
                state: fs_state.clone(),
            }],
            resources: vec![ResourceDescriptor {
                id: "agent".into(),
                kind: "agent".into(),
                treatment: ResourceTreatment::Reconnect,
                binding: BTreeMap::from([(
                    "ready".into(),
                    serde_json::to_string(&Ready::default()).unwrap(),
                )]),
            }],
            owned_volumes: Vec::new(),
            requires: Vec::new(),
        };
        let checkpoint_bytes = checkpoint.to_canonical_bytes().unwrap();
        let checkpoint_root = ObjectId::from_bytes(&checkpoint_bytes).unwrap();
        std::fs::write(source.join("checkpoint.json"), checkpoint_bytes).unwrap();
        let snapshot_id = SnapshotId::new("snap_00000000000000000000000000000002").unwrap();
        let manifest = Manifest {
            schema: SCHEMA.into(),
            snapshot_id: snapshot_id.clone(),
            scope: SnapshotScope::Full,
            state: SnapshotState::Checkpoint(CheckpointSnapshotState {
                checkpoint_id: checkpoint.checkpoint_id,
                checkpoint_root: checkpoint_root.to_string(),
                restore_intents: vec!["clone".into(), "resume".into()],
                requirements_summary: BTreeMap::from([
                    ("vcpus".into(), serde_json::Value::from(1)),
                    ("max_vcpus".into(), serde_json::Value::from(1)),
                    ("memory_mib".into(), serde_json::Value::from(128)),
                    ("max_memory_mib".into(), serde_json::Value::from(128)),
                ]),
            }),
            capture: SnapshotCapture {
                created_at: "2026-09-01T00:00:00Z".into(),
                source_lineage: Some("test-box".into()),
                source_checkpoint: Some("checkpoint_archive".into()),
                consistency: SnapshotConsistency::ApplicationConsistent,
            },
            image: ImageRef {
                reference: "docker.io/library/alpine:3.20".into(),
                manifest_digest:
                    "sha256:0000000000000000000000000000000000000000000000000000000000000002".into(),
            },
            root_disk: SnapshotRootDisk::Managed,
            parent: None,
            extensions: BTreeMap::new(),
            requires: Vec::new(),
        };
        let error = save_direct_checkpoint_snapshot(
            &manifest,
            &BTreeMap::new(),
            "checkpoint-archive",
            &source,
            &archive,
            false,
            false,
            crate::test_support::DEFAULT_FS_STATE_LIMIT,
        )
        .await
        .unwrap_err();
        assert!(
            error.to_string().contains("max_filesystem_state_mib"),
            "{error}"
        );
        assert!(!archive.exists());

        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(
            home.join("config.json"),
            r#"{"snapshots": {"max_filesystem_state_mib": 8}}"#,
        )
        .unwrap();
        let local = crate::test_support::local_backend_builder(&home)
            .build()
            .unwrap();

        save_direct_checkpoint_snapshot(
            &manifest,
            &BTreeMap::new(),
            "checkpoint-archive",
            &source,
            &archive,
            false,
            false,
            local.config().fs_state_limit(),
        )
        .await
        .unwrap();
        // Inspect the actual transport, not just same-reader roundtrip results.
        let compressed = tokio::fs::File::open(&archive).await.unwrap();
        let decoder = ZstdDecoder::new(tokio::io::BufReader::new(compressed));
        let mut tar = tokio_tar::Archive::new(decoder);
        let mut entries = tar.entries().unwrap();
        let mut found_sparse = false;
        while let Some(entry) = futures::StreamExt::next(&mut entries).await {
            let entry = entry.unwrap();
            if entry.path().unwrap() == Path::new(&archive_layer_path) {
                assert!(entry.header().entry_type().is_gnu_sparse());
                assert!(entry.header().as_gnu().unwrap().is_extended());
                assert!(entry.header().entry_size().unwrap() < 4 * 1024 * 1024);
                found_sparse = true;
            }
        }
        assert!(found_sparse);
        let plain_archive = directory.path().join("checkpoint-plain.msnap");
        let mut decoder = ZstdDecoder::new(BufReader::new(
            tokio::fs::File::open(&archive).await.unwrap(),
        ));
        let mut plain_file = tokio::fs::File::create(&plain_archive).await.unwrap();
        tokio::io::copy(&mut decoder, &mut plain_file)
            .await
            .unwrap();
        plain_file.sync_all().await.unwrap();
        drop(plain_file);

        for archive_path in [&archive, &plain_archive] {
            for disk_only in [false, true] {
                let mut inspected = crate::SandboxConfig::default();
                if disk_only {
                    inspected.snapshot_restore_mode =
                        crate::sandbox::config::SnapshotRestoreMode::DiskOnly;
                }
                inspected
                    .apply_archive_metadata(archive_path)
                    .await
                    .unwrap();

                assert_eq!(
                    inspected.snapshot_parent.as_deref(),
                    Some(snapshot_id.as_str())
                );
                assert_eq!(inspected.restore_resources.geometry.is_some(), !disk_only);
                assert_eq!(
                    inspected.restore_resources.agent_ready.is_some(),
                    !disk_only
                );
                if !disk_only {
                    let geometry = inspected.restore_resources.geometry.unwrap();
                    assert_eq!((geometry.vcpus, geometry.memory_mib), (1, 128));
                }
                assert_eq!(
                    inspected
                        .restore_resources
                        .archive_manifest
                        .unwrap()
                        .digest()
                        .unwrap(),
                    manifest.digest().unwrap()
                );
                assert!(
                    !child_stage.exists(),
                    "inspection must not create child staging"
                );
                assert!(!home.join("snapshots").join(snapshot_id.as_str()).exists());
            }
        }

        std::fs::remove_dir_all(&source).unwrap();
        let rejected_stage = directory.path().join("security-override-child");
        let error = local
            .materialize_archive_for_child(
                &archive,
                &crate::context::local::creation::CreationStorage::for_test(&rejected_stage),
                false,
                None,
                &Default::default(),
                Some(
                    &crate::SandboxConfigPatch::new().spec(
                        microsandbox_types::SandboxSpecPatch::new()
                            .security_profile(microsandbox_types::SecurityProfile::Restricted),
                    ),
                ),
                None,
            )
            .await
            .err()
            .expect("full execution cannot change boot security");
        assert!(matches!(error, MicrosandboxError::Unsupported { .. }));
        assert!(!rejected_stage.join(".checkpoint-restore").exists());
        assert!(!home.join("snapshots").join(snapshot_id.as_str()).exists());
        let restored = materialize_archive_for_child(&local, &archive, &child_stage, false)
            .await
            .unwrap();

        assert_eq!(restored.manifest.snapshot_id, snapshot_id);
        assert!(restored.checkpoint_restore.is_some());
        assert_eq!(restored.upper_layers.len(), 2);
        assert!(child_stage.join(".checkpoint-restore").exists());
        assert!(!child_stage.join(snapshot_id.as_str()).exists());
        assert!(!home.join("snapshots").join(snapshot_id.as_str()).exists());

        let disk_child_stage = directory.path().join("disk-child");
        let disk_restored = local
            .materialize_archive_for_child(
                &archive,
                &crate::context::local::creation::CreationStorage::for_test(&disk_child_stage),
                true,
                None,
                &Default::default(),
                Some(
                    &crate::SandboxConfigPatch::new().spec(
                        microsandbox_types::SandboxSpecPatch::new()
                            .security_profile(microsandbox_types::SecurityProfile::Restricted),
                    ),
                ),
                None,
            )
            .await
            .unwrap();
        assert!(disk_restored.checkpoint_restore.is_none());
        assert_eq!(disk_restored.upper_layers.len(), 2);
        assert!(!disk_child_stage.join(".checkpoint-restore").exists());

        let loaded = load_snapshot(&local, &archive, None).await.unwrap();
        assert_eq!(loaded.id(), snapshot_id.as_str());
        assert_eq!(loaded.state_kind, "checkpoint");
        assert!(
            loaded
                .path()
                .join(CHECKPOINT_DIRECTORY)
                .join("checkpoint.json")
                .is_file()
        );
        let imported_store =
            LocalObjectStore::open(loaded.path().join(CHECKPOINT_DIRECTORY)).unwrap();
        assert_eq!(
            std::fs::read(imported_store.object_path(&fs_state)).unwrap(),
            fs_state_bytes
        );

        let resaved = directory.path().join("checkpoint-resaved.tar.zst");
        save_snapshot(
            &local,
            loaded.path().to_string_lossy().as_ref(),
            &resaved,
            SaveOpts::default(),
        )
        .await
        .unwrap();
        let second_destination = directory.path().join("second-import");
        let reloaded = load_snapshot(&local, &resaved, Some(&second_destination))
            .await
            .unwrap();
        assert_eq!(reloaded.id(), snapshot_id.as_str());
        assert!(
            reloaded
                .path()
                .join(CHECKPOINT_DIRECTORY)
                .join("checkpoint.json")
                .is_file()
        );

        // Inventory-free archives must enforce the same admission budget.
        let without_inventory = directory.path().join("without-inventory.tar");
        let compressed = tokio::fs::File::open(&archive).await.unwrap();
        let mut decoder = ZstdDecoder::new(tokio::io::BufReader::new(compressed));
        let mut decoded = Vec::new();
        decoder.read_to_end(&mut decoded).await.unwrap();
        let mut source_tar = tar::Archive::new(decoded.as_slice());
        let mut builder = tar::Builder::new(std::fs::File::create(&without_inventory).unwrap());
        for entry in source_tar.entries().unwrap() {
            let mut entry = entry.unwrap();
            let path = entry.path().unwrap().into_owned();
            if path == Path::new("archive.json") {
                continue;
            }
            let mut bytes = Vec::new();
            std::io::Read::read_to_end(&mut entry, &mut bytes).unwrap();
            let mut header = tar::Header::new_gnu();
            header.set_mode(0o600);
            header.set_size(bytes.len() as u64);
            header.set_cksum();
            builder
                .append_data(&mut header, path, bytes.as_slice())
                .unwrap();
        }
        builder.finish().unwrap();
        drop(builder);

        let destination = directory.path().join("without-inventory-import");
        let imported = load_snapshot(&local, &without_inventory, Some(&destination))
            .await
            .unwrap();
        assert_eq!(imported.id(), snapshot_id.as_str());

        let default_home = directory.path().join("default-home");
        let receiving = crate::test_support::local_backend_builder(&default_home)
            .build()
            .unwrap();
        assert_eq!(
            receiving.config().fs_state_limit(),
            crate::test_support::DEFAULT_FS_STATE_LIMIT
        );
        for input in [&archive, &without_inventory] {
            let error = load_snapshot_with_options(
                &receiving,
                input,
                LoadOpts {
                    group: Some("budget-rejected".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
            assert!(
                error.to_string().contains("max_filesystem_state_mib"),
                "{error}"
            );
            assert!(!receiving.snapshots_dir().join("budget-rejected").exists());
        }
    }

    /// Encode a generic virtio state for a virtio-fs device with `backend_len` bytes of backend
    /// state, in the msb_krun device-state format.
    fn virtio_fs_state(backend_len: usize) -> Vec<u8> {
        let mut device_state = b"MSBKFS\0\0".to_vec();
        device_state.extend_from_slice(&1u16.to_le_bytes());
        device_state.extend_from_slice(&0u64.to_le_bytes());
        device_state.extend_from_slice(&u32::try_from(backend_len).unwrap().to_le_bytes());
        device_state.resize(device_state.len() + backend_len, 0x5a);

        let mut bytes = b"MSBKVIO\0\0".to_vec();
        bytes.extend_from_slice(&2u16.to_le_bytes());
        bytes.extend_from_slice(&1u64.to_le_bytes());
        bytes.extend_from_slice(&3u32.to_le_bytes());
        bytes.extend_from_slice(b"fs0");
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&26u32.to_le_bytes());
        // Feature, queue and shm selectors, status, config generation, interrupt status, no IRQ
        // line, acked features and an empty queue list.
        bytes.extend_from_slice(&[0; 6 * 4 + 8 + 1 + 8 + 4]);
        bytes.extend_from_slice(&u32::try_from(device_state.len()).unwrap().to_le_bytes());
        bytes.extend_from_slice(&device_state);
        bytes
    }
}
