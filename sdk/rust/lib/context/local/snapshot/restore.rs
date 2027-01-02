//! Local backend: Child-owned materialization for full snapshot restore.

mod additional_disks;
mod owned;

pub(crate) use additional_disks::{apply_additional_disks, materialize_additional_disks};
pub(crate) use owned::materialize_owned_volumes;

use std::path::{Path, PathBuf};

use microsandbox_image::checkpoint::{CheckpointClosure, ObjectId};
use microsandbox_image::snapshot::SnapshotRootDisk;
use microsandbox_runtime::checkpoint;
use microsandbox_runtime::launch::{CheckpointRestoreConfig, RootfsUpperLayerConfig};

use crate::context::local::creation::CreationStorage;
use crate::{MicrosandboxError, MicrosandboxResult, Operation, UnsupportedReason};

use super::copy::copy_private_payload;
use super::create::{copy_checkpoint_file, stage_checkpoint_closure};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const CHILD_CHECKPOINT_DIRECTORY: &str = ".checkpoint-restore";

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Child-owned construction state prepared from one installed checkpoint snapshot.
pub(crate) struct CheckpointChildMaterialization {
    /// Eager memory/device restore source consumed during the first launch.
    pub(crate) restore: CheckpointRestoreConfig,
    /// Complete root chain ending in a fresh child-private writable head.
    pub(crate) upper_layers: Vec<RootfsUpperLayerConfig>,
    /// Independent managed-volume images, keyed by their captured guest mount paths.
    pub(crate) disk_mounts: Vec<microsandbox_types::VolumeMount>,
}

/// Child-owned disk state materialized without restoring checkpoint execution.
pub(crate) struct CheckpointDiskMaterialization {
    /// Complete root chain ending in a fresh child-private writable head.
    pub(crate) upper_layers: Vec<RootfsUpperLayerConfig>,
    pub(crate) disk_mounts: Vec<microsandbox_types::VolumeMount>,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Copy one validated installed closure into child staging and create its private disk successor.
pub(crate) async fn materialize_checkpoint_for_child(
    source: &CheckpointRestoreConfig,
    child_stage: &CreationStorage,
    root_disk: &SnapshotRootDisk,
    choices: &crate::sandbox::restore_resources::RestoreResources,
    fs_state_limit: usize,
) -> MicrosandboxResult<CheckpointChildMaterialization> {
    // Validate once after obtaining child-owned files. Validating the source first neither
    // protects against a later source mutation nor substitutes for validation of the child.
    let closure_destination = child_stage.join(CHILD_CHECKPOINT_DIRECTORY);
    let source_path = source.closure.clone();
    let destination_for_copy = closure_destination.clone();
    let pin = super::lease::pin_source(&source_path)?;
    {
        let worker_storage = child_stage.clone();
        tokio::task::spawn_blocking(move || {
            let _storage = worker_storage;

            let _lease = pin;
            std::fs::create_dir_all(destination_for_copy.parent().expect("child staging"))?;
            stage_checkpoint_closure(
                &source_path,
                &destination_for_copy,
                _storage.copy_snapshot_files,
            )
        })
    }
    .await
    .map_err(|error| MicrosandboxError::Custom(format!("checkpoint child copy task: {error}")))??;

    materialize_checkpoint_child_state(
        &closure_destination,
        &source.checkpoint_root,
        &source.checkpoint_id,
        child_stage,
        root_disk,
        choices,
        fs_state_limit,
    )
    .await
}

/// Materialize only the disk closure from an installed or extracted full snapshot.
///
/// The source checkpoint is opened portably because memory and execution compatibility are
/// irrelevant to a cold boot. Only referenced disk layers are copied into child staging.
pub(crate) async fn materialize_checkpoint_disk_for_child(
    closure: &Path,
    checkpoint_root: &str,
    checkpoint_id: &str,
    child_stage: &CreationStorage,
    root_disk: &SnapshotRootDisk,
    choices: &crate::sandbox::restore_resources::RestoreResources,
    fs_state_limit: usize,
) -> MicrosandboxResult<CheckpointDiskMaterialization> {
    let source_closure =
        open_checkpoint_closure(closure, checkpoint_root, true, fs_state_limit).await?;
    validate_checkpoint_identity(&source_closure, checkpoint_id)?;
    validate_root_disk_closure(&source_closure, root_disk, true)?;
    let upper_layers =
        materialize_checkpoint_disk_layers(&source_closure, child_stage, root_disk).await?;
    let disk_mounts =
        materialize_closure_disks(&source_closure, child_stage, root_disk, choices).await?;
    Ok(CheckpointDiskMaterialization {
        upper_layers,
        disk_mounts,
    })
}

/// Adopt an already child-owned closure and create its private disk successor.
///
/// Direct archive restore extracts the closure inside child staging, then renames it to the final
/// eager-restore location. Keeping disk-chain construction separate avoids copying the closure a
/// second time.
pub(crate) async fn materialize_checkpoint_child_state(
    closure_destination: &Path,
    checkpoint_root: &str,
    checkpoint_id: &str,
    child_stage: &CreationStorage,
    root_disk: &SnapshotRootDisk,
    choices: &crate::sandbox::restore_resources::RestoreResources,
    fs_state_limit: usize,
) -> MicrosandboxResult<CheckpointChildMaterialization> {
    let child_closure =
        open_checkpoint_closure(closure_destination, checkpoint_root, false, fs_state_limit)
            .await?;
    validate_checkpoint_identity(&child_closure, checkpoint_id)?;
    validate_root_disk_closure(&child_closure, root_disk, false)?;
    // The runtime admits this closure's layers by inode. Linking keeps their roots reusable.
    let child_stage = &child_stage.for_child_private_sources();
    let upper_layers =
        materialize_checkpoint_disk_layers(&child_closure, child_stage, root_disk).await?;
    let disk_mounts =
        materialize_closure_disks(&child_closure, child_stage, root_disk, choices).await?;

    Ok(CheckpointChildMaterialization {
        restore: CheckpointRestoreConfig {
            memory_descriptor: false,
            network_gateway_mac: checkpoint::captured_gateway_mac(
                &child_closure.checkpoint().resources,
            )
            .map_err(MicrosandboxError::SnapshotIntegrity)?,
            external_mount_policy: Default::default(),
            external_mounts: Vec::new(),
            unavailable_disks: Default::default(),
            local_branch: false,
            forked: false,
            memory_mode: None,
            closure: closure_destination.to_path_buf(),
            checkpoint_root: checkpoint_root.to_string(),
            checkpoint_id: checkpoint_id.to_string(),
        },
        upper_layers,
        disk_mounts,
    })
}

/// Materialize installed file-snapshot layers into child-owned storage and add a writable head.
pub(crate) async fn materialize_file_snapshot_for_child(
    sources: &[RootfsUpperLayerConfig],
    virtual_size: u64,
    child_stage: &CreationStorage,
    root_disk: &SnapshotRootDisk,
) -> MicrosandboxResult<CheckpointDiskMaterialization> {
    if sources.is_empty() || matches!(root_disk, SnapshotRootDisk::Tmpfs { .. }) {
        return Err(MicrosandboxError::SnapshotIntegrity(
            "file snapshot has no restorable disk closure".into(),
        ));
    }
    let mut layers = Vec::with_capacity(sources.len() + 1);
    for (index, source) in sources.iter().enumerate() {
        let target = checkpoint_layer_target(child_stage, root_disk, index, &source.format)?;
        let source_path = source.path.clone();
        let target_for_copy = target.clone();
        let predecessor = layers
            .last()
            .map(|layer: &RootfsUpperLayerConfig| layer.path.clone());
        let pin = super::lease::pin_source(&source_path)?;
        {
            let worker_storage = child_stage.clone();
            tokio::task::spawn_blocking(move || {
                let _storage = worker_storage;

                let _lease = pin;
                std::fs::create_dir_all(target_for_copy.parent().expect("child staging"))?;
                copy_child_disk_layer(
                    &source_path,
                    &target_for_copy,
                    predecessor.as_deref(),
                    _storage.copy_snapshot_files,
                )
            })
        }
        .await
        .map_err(|error| {
            MicrosandboxError::Custom(format!("snapshot layer copy task: {error}"))
        })??;

        layers.push(RootfsUpperLayerConfig {
            path: target,
            format: source.format.clone(),
        });
    }
    append_private_writable_head(&mut layers, virtual_size, child_stage, root_disk).await?;
    Ok(CheckpointDiskMaterialization {
        upper_layers: layers,
        disk_mounts: Vec::new(),
    })
}

/// Adopt a local handoff into the child's lasting layers.
///
/// Layers are linked unless their header needs relocation. When snapshot files are copied,
/// every lasting layer gets its own inode; the transient closure stays linked to the source.
pub(crate) async fn adopt_local_branch_for_child(
    sources: &[RootfsUpperLayerConfig],
    virtual_size: u64,
    child_stage: &CreationStorage,
    root_disk: &SnapshotRootDisk,
) -> MicrosandboxResult<Vec<RootfsUpperLayerConfig>> {
    let directory = child_stage.join(".branch-restore").join("layers");
    if sources.is_empty() || matches!(root_disk, SnapshotRootDisk::Tmpfs { .. }) {
        return Err(MicrosandboxError::SnapshotIntegrity(
            "local branch has no root layers".into(),
        ));
    }
    let owned_sources = sources.to_vec();
    let worker_storage = child_stage.clone();
    let backing_names = tokio::task::spawn_blocking(move || {
        let _storage = worker_storage;
        for source in &owned_sources {
            if source.path.parent() != Some(directory.as_path())
                || !std::fs::symlink_metadata(&source.path)?.is_file()
            {
                return Err(MicrosandboxError::SnapshotIntegrity(
                    "local branch layer is not child-owned".into(),
                ));
            }
        }
        let names = owned_sources
            .iter()
            .skip(1)
            .map(|layer| microsandbox_image::checkpoint::qcow2_backing_basename(&layer.path))
            .collect::<std::io::Result<Vec<_>>>()?;
        Ok(names)
    })
    .await
    .map_err(|error| MicrosandboxError::Runtime(format!("branch layer validation: {error}")))??;
    let mut layers: Vec<RootfsUpperLayerConfig> = Vec::with_capacity(sources.len() + 1);
    for (index, source) in sources.iter().enumerate() {
        let canonical = child_stage.join(source.path.file_name().expect("confined layer"));
        let mut target = if index == 0 {
            // Preserve the ordinary configured base for later cold startup.
            checkpoint_layer_target(child_stage, root_disk, 0, &source.format)?
        } else if let Some(name) = backing_names.get(index) {
            child_stage.join(name)
        } else {
            canonical.clone()
        };
        if tokio::fs::try_exists(&target).await.unwrap_or(false)
            || layers.iter().any(|layer| layer.path == target)
        {
            target = canonical;
        }
        if tokio::fs::try_exists(&target).await.unwrap_or(false)
            || layers.iter().any(|layer| layer.path == target)
        {
            return Err(MicrosandboxError::SnapshotIntegrity(
                "local branch layer name conflicts".into(),
            ));
        }
        let previous = layers.last().map(|layer| layer.path.clone());
        let unchanged_header = previous.as_ref().is_none_or(|path| {
            path.file_name().and_then(|name| name.to_str())
                == Some(backing_names[index - 1].as_str())
        });
        let source_path = source.path.clone();
        let target_path = target.clone();
        let worker_storage = child_stage.clone();
        tokio::task::spawn_blocking(move || {
            let storage = worker_storage;
            if unchanged_header && !storage.copy_snapshot_files {
                std::fs::hard_link(&source_path, &target_path)
            } else {
                // Relocate conflicting names without mutating a shared captured inode.
                copy_child_disk_layer(
                    &source_path,
                    &target_path,
                    previous.as_deref(),
                    storage.copy_snapshot_files,
                )
            }
        })
        .await
        .map_err(|error| {
            MicrosandboxError::Custom(format!("local disk relocation task: {error}"))
        })??;

        layers.push(RootfsUpperLayerConfig {
            path: target,
            format: source.format.clone(),
        });
    }
    // Exactly one owned name per chain layer remains after the consumed closure is removed.
    // This retains compaction/growth's basename and reclamation contracts.
    append_private_writable_head(&mut layers, virtual_size, child_stage, root_disk).await?;
    Ok(layers)
}

/// Build or reuse an installed full snapshot's verified memory image in the host cache.
///
/// Returns whether this call built the entry; `false` means it was already cached.
pub(crate) async fn prewarm_memory_cache(
    local: &crate::context::LocalContext,
    snapshot: &crate::snapshot::Checkpoint,
) -> MicrosandboxResult<bool> {
    let artifact =
        super::store::open_snapshot_leased(local, snapshot.path()?.to_string_lossy().as_ref())
            .await?;
    if artifact.digest() != snapshot.digest() {
        return Err(MicrosandboxError::SnapshotIntegrity(
            "snapshot was replaced since this handle was opened".into(),
        ));
    }
    let crate::snapshot::SnapshotState::Checkpoint(state) = &artifact.manifest().state else {
        return Err(MicrosandboxError::unsupported(
            Operation::SnapshotOps,
            UnsupportedReason::NotAvailable("memory cache prewarm requires a full snapshot".into()),
        ));
    };
    let checkpoint_root = ObjectId::new(&state.checkpoint_root)
        .map_err(|error| MicrosandboxError::SnapshotIntegrity(error.to_string()))?;
    let closure = artifact.path().join(super::create::CHECKPOINT_DIRECTORY);
    let cache_root = local.memory_cache_dir();
    let fs_state_limit = local.config().fs_state_limit();
    tokio::task::spawn_blocking(move || {
        let _artifact = artifact;
        prewarm_closure_memory(&closure, &checkpoint_root, cache_root, fs_state_limit)
    })
    .await
    .map_err(|error| MicrosandboxError::Runtime(format!("memory cache prewarm task: {error}")))?
}

/// Verify a closure's memory objects into the same cache entry a cached restore opens.
fn prewarm_closure_memory(
    closure: &Path,
    checkpoint_root: &ObjectId,
    cache_root: PathBuf,
    fs_state_limit: usize,
) -> MicrosandboxResult<bool> {
    let closure = CheckpointClosure::open(closure, Some(checkpoint_root), fs_state_limit)
        .map_err(|error| MicrosandboxError::SnapshotIntegrity(error.to_string()))?;
    let cached = checkpoint::MemoryCache::open(cache_root)?.materialize_parallel(
        closure.memory(),
        &closure.checkpoint().memory,
        |id, bytes| {
            closure
                .read_object_into(id, checkpoint::MAX_MEMORY_OBJECT_BYTES, bytes)
                .map_err(std::io::Error::other)
        },
    )?;
    Ok(!cached.cache_hit)
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

pub(crate) fn root_device(root: &SnapshotRootDisk) -> Option<&'static str> {
    match root {
        SnapshotRootDisk::Managed => Some("vdb"),
        SnapshotRootDisk::Flat => Some("vda"),
        SnapshotRootDisk::Tmpfs { .. } => None,
    }
}

async fn materialize_closure_disks(
    closure: &CheckpointClosure,
    child: &CreationStorage,
    root: &SnapshotRootDisk,
    choices: &crate::sandbox::restore_resources::RestoreResources,
) -> MicrosandboxResult<Vec<microsandbox_types::VolumeMount>> {
    let source = closure.root();
    let mut mounts = owned::materialize_owned_volumes(
        &closure.checkpoint().owned_volumes,
        source,
        child,
        choices,
    )
    .await?;
    mounts.extend(
        additional_disks::materialize_additional_disks(
            closure.disks(),
            &closure.checkpoint().resources,
            source,
            child,
            root_device(root),
            choices,
        )
        .await?,
    );
    Ok(mounts)
}

async fn open_checkpoint_closure(
    path: &Path,
    checkpoint_root: &str,
    portable: bool,
    fs_state_limit: usize,
) -> MicrosandboxResult<CheckpointClosure> {
    let expected = ObjectId::new(checkpoint_root)
        .map_err(|error| MicrosandboxError::SnapshotIntegrity(error.to_string()))?;

    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let opened = if portable {
            CheckpointClosure::open_portable(&path, Some(&expected), fs_state_limit)
        } else {
            CheckpointClosure::open(&path, Some(&expected), fs_state_limit)
        };

        opened.map_err(|error| MicrosandboxError::SnapshotIntegrity(error.to_string()))
    })
    .await
    .map_err(|error| MicrosandboxError::Runtime(format!("checkpoint validation: {error}")))?
}

fn validate_checkpoint_identity(
    closure: &CheckpointClosure,
    checkpoint_id: &str,
) -> MicrosandboxResult<()> {
    if closure.checkpoint().checkpoint_id != checkpoint_id {
        return Err(MicrosandboxError::SnapshotIntegrity(
            "checkpoint restore source has another identity".into(),
        ));
    }
    Ok(())
}

fn validate_root_disk_closure(
    closure: &CheckpointClosure,
    root_disk: &SnapshotRootDisk,
    disk_only: bool,
) -> MicrosandboxResult<()> {
    let expected_device = match root_disk {
        SnapshotRootDisk::Managed => Some("vdb"),
        SnapshotRootDisk::Flat => Some("vda"),
        SnapshotRootDisk::Tmpfs { .. } => None,
    };
    if disk_only && expected_device.is_none() {
        return Err(MicrosandboxError::unsupported(
            Operation::SnapshotOps,
            UnsupportedReason::NotAvailable(
                "disk-only restore is unavailable for a tmpfs root because its writable state is memory-resident"
                    .into(),
            ),
        ));
    }
    let roots = closure
        .disks()
        .iter()
        .filter(|disk| matches!(disk.device_id.as_str(), "vda" | "vdb"))
        .collect::<Vec<_>>();
    match (roots.as_slice(), expected_device) {
        ([], None) => Ok(()),
        ([disk], Some(device)) if disk.device_id == device => Ok(()),
        _ => Err(MicrosandboxError::SnapshotIntegrity(format!(
            "checkpoint disk closure does not match the {:?} root layout",
            root_disk
        ))),
    }
}

async fn materialize_checkpoint_disk_layers(
    closure: &CheckpointClosure,
    child_stage: &CreationStorage,
    root_disk: &SnapshotRootDisk,
) -> MicrosandboxResult<Vec<RootfsUpperLayerConfig>> {
    if matches!(root_disk, SnapshotRootDisk::Tmpfs { .. }) {
        return Ok(Vec::new());
    }
    let device_id = root_device(root_disk).expect("tmpfs returned above");
    let disk = closure
        .disks()
        .iter()
        .find(|disk| disk.device_id == device_id)
        .ok_or_else(|| {
            MicrosandboxError::SnapshotIntegrity("missing root disk generation".into())
        })?;
    let mut upper_layers = Vec::with_capacity(disk.layers.len() + 1);
    for (index, layer) in disk.layers.iter().enumerate() {
        let target = checkpoint_layer_target(child_stage, root_disk, index, &layer.format)?;
        let source_layer = closure.disk_layer_path(layer);
        let source_for_copy = source_layer.clone();
        let target_for_copy = target.clone();
        let predecessor = upper_layers
            .last()
            .map(|layer: &RootfsUpperLayerConfig| layer.path.clone());
        let pin = super::lease::pin_source(&source_for_copy)?;

        {
            let worker_storage = child_stage.clone();
            tokio::task::spawn_blocking(move || {
                let _storage = worker_storage;

                let _pin = pin;
                std::fs::create_dir_all(target_for_copy.parent().expect("child staging"))?;
                copy_child_disk_layer(
                    &source_for_copy,
                    &target_for_copy,
                    predecessor.as_deref(),
                    _storage.copy_snapshot_files,
                )
            })
        }
        .await
        .map_err(|error| {
            MicrosandboxError::Custom(format!("checkpoint disk copy task: {error}"))
        })??;

        upper_layers.push(RootfsUpperLayerConfig {
            path: target,
            format: layer.format.clone(),
        });
    }

    let virtual_size = disk
        .layers
        .last()
        .map(|layer| layer.virtual_size)
        .ok_or_else(|| {
            MicrosandboxError::SnapshotIntegrity("checkpoint disk closure is empty".into())
        })?;
    append_private_writable_head(&mut upper_layers, virtual_size, child_stage, root_disk).await?;
    Ok(upper_layers)
}

pub(crate) async fn append_private_writable_head(
    layers: &mut Vec<RootfsUpperLayerConfig>,
    virtual_size: u64,
    child_stage: &CreationStorage,
    root_disk: &SnapshotRootDisk,
) -> MicrosandboxResult<()> {
    let sealed_head = layers.last().ok_or_else(|| {
        MicrosandboxError::SnapshotIntegrity("snapshot disk closure is empty".into())
    })?;
    let prefix = match root_disk {
        SnapshotRootDisk::Managed => "upper",
        SnapshotRootDisk::Flat => "root",
        SnapshotRootDisk::Tmpfs { .. } => unreachable!("tmpfs returned above"),
    };
    let writable_head = child_stage.join(format!(
        "{prefix}-restore-{:016x}.qcow2",
        rand::random::<u64>()
    ));
    let writable_head_for_create = writable_head.clone();
    let sealed_path = sealed_head.path.clone();
    let sealed_format = sealed_head.format.clone();
    // imago's file driver issues plain blocking reads, writes and fsyncs from its async
    // methods, so the create stays on a blocking thread. It needs no reactor or timers.
    let runtime = tokio::runtime::Handle::current();
    {
        let worker_storage = child_stage.clone();
        tokio::task::spawn_blocking(move || -> MicrosandboxResult<()> {
            let _storage = worker_storage;

            runtime.block_on(microsandbox_image::checkpoint::create_qcow2_overlay(
                &writable_head_for_create,
                virtual_size,
                &sealed_path,
                &sealed_format,
            ))?;
            Ok(())
        })
    }
    .await
    .map_err(|error| {
        MicrosandboxError::Custom(format!("checkpoint overlay create task: {error}"))
    })??;
    layers.push(RootfsUpperLayerConfig {
        path: writable_head,
        format: "qcow2".into(),
    });
    Ok(())
}

fn copy_child_disk_layer(
    source: &Path,
    target: &Path,
    predecessor: Option<&Path>,
    copy_files: bool,
) -> std::io::Result<()> {
    if let Some(predecessor) = predecessor {
        // Only qcow2 layers may have a predecessor. Their relocated header must not write into
        // an inode shared with the source artifact or another restored child.
        copy_private_payload(source, target)?;
        microsandbox_image::checkpoint::relocate_qcow2_backing(target, predecessor)
    } else {
        copy_checkpoint_file(source, target, copy_files)
    }
}

fn checkpoint_layer_target(
    child_stage: &Path,
    root_disk: &SnapshotRootDisk,
    index: usize,
    format: &str,
) -> MicrosandboxResult<PathBuf> {
    let prefix = match root_disk {
        SnapshotRootDisk::Managed => "upper",
        SnapshotRootDisk::Flat => "root",
        SnapshotRootDisk::Tmpfs { .. } => unreachable!("tmpfs has no disk layers"),
    };
    match (index, format) {
        (0, "raw") if matches!(root_disk, SnapshotRootDisk::Managed) => {
            Ok(child_stage.join("upper.ext4"))
        }
        (0, "raw") => Ok(child_stage.join("rootfs.raw")),
        (0, "qcow2") => Ok(child_stage.join(format!("{prefix}-sealed-000.qcow2"))),
        (_, "qcow2") => Ok(child_stage.join(format!("{prefix}-sealed-{index:03}.qcow2"))),
        _ => Err(MicrosandboxError::SnapshotIntegrity(format!(
            "checkpoint disk layer {index} uses unsupported format {format:?}"
        ))),
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use microsandbox_image::checkpoint::{
        CaptureIntent, CheckpointManifest, ContentRef, DiskGenerationManifest, DiskLayerRef,
        LocalObjectStore, MemoryCaptureMode, MemoryExtent, MemoryExtentContent, MemoryManifest,
        sparse_file_integrity,
    };

    use crate::context::local::creation::CreationStorage;

    use super::*;

    #[tokio::test]
    async fn local_adoption_preserves_owned_layers_and_cold_boot_base() {
        for (root_disk, base_name) in [
            (SnapshotRootDisk::Managed, "upper.ext4"),
            (SnapshotRootDisk::Flat, "rootfs.raw"),
        ] {
            for overlay_count in [0, 1, 3] {
                for copy_files in [false, true] {
                    let dir = tempfile::tempdir().unwrap();
                    let child = dir.path().join("child");
                    let layers = child.join(".branch-restore/layers");
                    std::fs::create_dir_all(&layers).unwrap();
                    let base = layers.join("layer_base.raw");
                    std::fs::write(&base, vec![29; 131072]).unwrap();
                    let mut sources = vec![RootfsUpperLayerConfig {
                        path: base.clone(),
                        format: "raw".into(),
                    }];
                    for index in 0..overlay_count {
                        let alias = layers.join(if index == 0 {
                            base_name.into()
                        } else {
                            format!("native-{}.qcow2", index - 1)
                        });
                        let previous = sources.last().unwrap();
                        std::fs::hard_link(&previous.path, &alias).unwrap();
                        let overlay = layers.join(format!("layer_overlay_{index}.qcow2"));
                        microsandbox_image::checkpoint::create_qcow2_overlay(
                            &overlay,
                            131072,
                            &alias,
                            &previous.format,
                        )
                        .await
                        .unwrap();
                        sources.push(RootfsUpperLayerConfig {
                            path: overlay,
                            format: "qcow2".into(),
                        });
                    }
                    let original = sources
                        .iter()
                        .map(|layer| std::fs::read(&layer.path).unwrap())
                        .collect::<Vec<_>>();
                    let mut storage = CreationStorage::for_test(&child);
                    storage.copy_snapshot_files = copy_files;
                    let result =
                        adopt_local_branch_for_child(&sources, 131072, &storage, &root_disk)
                            .await
                            .unwrap();
                    assert_eq!(result.len(), sources.len() + 1);
                    assert_eq!(result[0].path, child.join(base_name));
                    assert_eq!(std::fs::read(&result[0].path).unwrap(), original[0]);
                    for ((source, bytes), _owned) in sources.iter().zip(original).zip(&result) {
                        assert_eq!(std::fs::read(&source.path).unwrap(), bytes);
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::{MetadataExt, PermissionsExt};
                            let owned = std::fs::metadata(&_owned.path).unwrap();
                            assert_eq!(
                                std::fs::metadata(&source.path).unwrap().ino() == owned.ino(),
                                !copy_files
                            );
                            if copy_files {
                                assert_eq!(owned.permissions().mode() & 0o777, 0o600);
                            }
                        }
                    }
                    let head = &result.last().unwrap().path;
                    assert_eq!(head.parent(), Some(child.as_path()));
                    // Ordinary completion removes the entire transient closure. Exactly the listed
                    // owned chain remains, with no alias names left to defeat later reclamation.
                    std::fs::remove_dir_all(child.join(".branch-restore")).unwrap();
                    for pair in result.windows(2) {
                        let predecessor =
                            microsandbox_image::checkpoint::qcow2_backing_basename(&pair[1].path)
                                .unwrap();
                        assert_eq!(child.join(predecessor), pair[0].path);
                    }
                    let restored = dir.path().join("durable-child");
                    materialize_file_snapshot_for_child(
                        &result[..result.len() - 1],
                        131072,
                        &CreationStorage::for_test(&restored),
                        &root_disk,
                    )
                    .await
                    .unwrap();
                    assert_eq!(
                        std::fs::read(child.join(base_name)).unwrap(),
                        vec![29; 131072]
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn copied_batch_branch_keeps_receipted_handoff_links() {
        let dir = tempfile::tempdir().unwrap();
        let handoff = dir.path().join("handoff");
        let layer = Path::new("layers/layer_base.raw");
        std::fs::create_dir_all(handoff.join("layers")).unwrap();
        std::fs::write(handoff.join(layer), vec![31; 131072]).unwrap();
        std::fs::write(handoff.join("local-disk-admission.json"), b"[]").unwrap();
        std::fs::write(handoff.join("branch.json"), b"{}").unwrap();
        let batch = dir.path().join("batch");
        let child = dir.path().join("child");
        let closure = child.join(".branch-restore");
        let mut storage = CreationStorage::for_test(&child);
        storage.copy_snapshot_files = true;

        // A batch sibling receives its closure through batch staging, as branch capture does.
        crate::snapshot::stage_local_branch_closure(&handoff, &batch).unwrap();
        crate::snapshot::stage_local_branch_closure(&batch, &closure).unwrap();
        let staged = closure.join(layer);
        let layers = adopt_local_branch_for_child(
            &[RootfsUpperLayerConfig {
                path: staged.clone(),
                format: "raw".into(),
            }],
            131072,
            &storage,
            &SnapshotRootDisk::Flat,
        )
        .await
        .unwrap();

        assert_eq!(std::fs::read(&layers[0].path).unwrap(), vec![31; 131072]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            // Runtime receipts bind device, inode, length, and mtime. The staged handoff must
            // keep all of them, while the child's lasting layer gets its own private inode.
            let stamp = |path: &Path| {
                let metadata = std::fs::metadata(path).unwrap();
                (
                    metadata.dev(),
                    metadata.ino(),
                    metadata.len(),
                    metadata.modified().unwrap(),
                )
            };
            assert_eq!(stamp(&staged), stamp(&handoff.join(layer)));
            let lasting = std::fs::metadata(&layers[0].path).unwrap();
            assert_ne!(lasting.ino(), stamp(&staged).1);
            assert_eq!(lasting.permissions().mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn prewarm_fills_the_entry_a_cached_restore_reuses() {
        let temp = tempfile::tempdir().unwrap();
        let closure = temp.path().join("checkpoint");
        let store = LocalObjectStore::open(&closure).unwrap();
        let ram = vec![0x5a; 64 * 1024];
        let memory = MemoryManifest {
            schema: "microsandbox.memory/1".into(),
            architecture: std::env::consts::ARCH.into(),
            guest_page_size: 4096,
            topology_generation: 1,
            generation: 1,
            capture_mode: MemoryCaptureMode::Full,
            pause_generation: 3,
            extents: vec![MemoryExtent {
                start: 0,
                length: ram.len() as u64,
                content: MemoryExtentContent::Object(ContentRef {
                    object: store.put_bytes(&ram).unwrap(),
                    object_offset: 0,
                }),
            }],
        };
        let checkpoint = CheckpointManifest {
            schema: "microsandbox.checkpoint/1".into(),
            checkpoint_id: "checkpoint_prewarm".into(),
            capture_intent: CaptureIntent::FullSnapshot,
            geometry: microsandbox_image::checkpoint::CheckpointGeometry {
                vcpus: 1,
                max_vcpus: 1,
                memory_mib: 128,
                max_memory_mib: 128,
            },
            architecture: std::env::consts::ARCH.into(),
            pause_generation: 3,
            execution_state: store.put_bytes(b"execution").unwrap(),
            memory: store
                .put_bytes(&memory.to_canonical_bytes().unwrap())
                .unwrap(),
            disks: Vec::new(),
            devices: Vec::new(),
            resources: Vec::new(),
            owned_volumes: Vec::new(),
            requires: Vec::new(),
        };
        let checkpoint_bytes = checkpoint.to_canonical_bytes().unwrap();
        let checkpoint_root = ObjectId::from_bytes(&checkpoint_bytes).unwrap();
        std::fs::write(closure.join("checkpoint.json"), checkpoint_bytes).unwrap();
        let cache_root = temp.path().join("cache/memory");
        let limit = crate::test_support::DEFAULT_FS_STATE_LIMIT;

        assert!(
            prewarm_closure_memory(&closure, &checkpoint_root, cache_root.clone(), limit).unwrap()
        );
        assert!(
            !prewarm_closure_memory(&closure, &checkpoint_root, cache_root.clone(), limit).unwrap()
        );

        let opened = CheckpointClosure::open(&closure, Some(&checkpoint_root), limit).unwrap();
        let cached = checkpoint::MemoryCache::open(&cache_root)
            .unwrap()
            .materialize_parallel(opened.memory(), &opened.checkpoint().memory, |_, _| {
                panic!("a prewarmed cache reread a memory object")
            })
            .unwrap();
        assert!(cached.cache_hit);
        let mut bytes = vec![0; ram.len()];
        std::io::Read::read_exact(&mut &cached.file, &mut bytes).unwrap();
        assert_eq!(bytes, ram);
    }

    #[test]
    fn checkpoint_layer_paths_preserve_root_layout() {
        let child = Path::new("child");
        assert_eq!(
            checkpoint_layer_target(child, &SnapshotRootDisk::Managed, 0, "raw").unwrap(),
            child.join("upper.ext4")
        );
        assert_eq!(
            checkpoint_layer_target(child, &SnapshotRootDisk::Flat, 0, "raw").unwrap(),
            child.join("rootfs.raw")
        );
        assert_eq!(
            checkpoint_layer_target(child, &SnapshotRootDisk::Flat, 1, "qcow2").unwrap(),
            child.join("root-sealed-001.qcow2")
        );
    }

    #[tokio::test]
    async fn child_owns_restore_closure_and_a_private_writable_head() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let store = LocalObjectStore::open(&source).unwrap();
        let memory_bytes = b"restored-memory";
        let memory_object = store.put_bytes(memory_bytes).unwrap();
        let memory = MemoryManifest {
            schema: "microsandbox.memory/1".into(),
            architecture: std::env::consts::ARCH.into(),
            guest_page_size: 4096,
            topology_generation: 1,
            generation: 1,
            capture_mode: MemoryCaptureMode::Full,
            pause_generation: 7,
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

        let layers = source.join("layers");
        std::fs::create_dir(&layers).unwrap();
        let source_layer = layers.join("layer_base.raw");
        let layer_file = std::fs::File::create(&source_layer).unwrap();
        layer_file.set_len(4 * 1024 * 1024).unwrap();
        // Windows cannot clone a fixture while its writable handle remains open.
        drop(layer_file);
        let layer_integrity = sparse_file_integrity(&source_layer).unwrap();
        let disk = DiskGenerationManifest {
            schema: "microsandbox.disk-generation/1".into(),
            volume_id: "vol_test".into(),
            device_id: "vda".into(),
            generation: 1,
            layers: vec![DiskLayerRef {
                file_size: std::fs::metadata(&source_layer).unwrap().len(),
                layer_id: "layer_base".into(),
                format: "raw".into(),
                virtual_size: 4 * 1024 * 1024,
                predecessor: None,
                integrity_root: Some(layer_integrity.root.clone()),
            }],
            head: "layer_base".into(),
            pause_generation: 7,
        };
        let disk_id = store
            .put_bytes(&disk.to_canonical_bytes().unwrap())
            .unwrap();
        let checkpoint = CheckpointManifest {
            schema: "microsandbox.checkpoint/1".into(),
            checkpoint_id: "checkpoint_test".into(),
            capture_intent: CaptureIntent::FullSnapshot,
            geometry: microsandbox_image::checkpoint::CheckpointGeometry {
                vcpus: 1,
                max_vcpus: 1,
                memory_mib: 128,
                max_memory_mib: 128,
            },
            architecture: std::env::consts::ARCH.into(),
            pause_generation: 7,
            execution_state: execution_id,
            memory: memory_id,
            disks: vec![disk_id],
            devices: Vec::new(),
            resources: Vec::new(),
            owned_volumes: Vec::new(),
            requires: Vec::new(),
        };
        let checkpoint_bytes = checkpoint.to_canonical_bytes().unwrap();
        let checkpoint_root = ObjectId::from_bytes(&checkpoint_bytes).unwrap();
        std::fs::write(source.join("checkpoint.json"), checkpoint_bytes).unwrap();
        let restore = CheckpointRestoreConfig {
            memory_descriptor: false,
            network_gateway_mac: None,
            external_mount_policy: Default::default(),
            external_mounts: Vec::new(),
            unavailable_disks: Default::default(),
            local_branch: false,
            forked: false,
            memory_mode: None,
            closure: source.clone(),
            checkpoint_root: checkpoint_root.to_string(),
            checkpoint_id: checkpoint.checkpoint_id,
        };
        let child = temp.path().join("child");
        let disk_child = temp.path().join("disk-child");

        let disk_materialized = materialize_checkpoint_disk_for_child(
            &restore.closure,
            &restore.checkpoint_root,
            &restore.checkpoint_id,
            &CreationStorage::for_test(&disk_child),
            &SnapshotRootDisk::Flat,
            &Default::default(),
            crate::test_support::DEFAULT_FS_STATE_LIMIT,
        )
        .await
        .unwrap();
        assert_eq!(disk_materialized.upper_layers.len(), 2);
        assert_eq!(
            disk_materialized.upper_layers[0]
                .path
                .file_name()
                .and_then(|value| value.to_str()),
            Some("rootfs.raw")
        );
        assert!(
            disk_materialized.upper_layers[1]
                .path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("root-restore-")
        );
        assert!(!disk_child.join(CHILD_CHECKPOINT_DIRECTORY).exists());

        // Copy mode copies once, where the installed artifact meets the child.
        let mut copied_disk_storage = CreationStorage::for_test(temp.path().join("copied-disk"));
        copied_disk_storage.copy_snapshot_files = true;
        let copied_disk = materialize_checkpoint_disk_for_child(
            &restore.closure,
            &restore.checkpoint_root,
            &restore.checkpoint_id,
            &copied_disk_storage,
            &SnapshotRootDisk::Flat,
            &Default::default(),
            crate::test_support::DEFAULT_FS_STATE_LIMIT,
        )
        .await
        .unwrap();
        let mut copied_storage = CreationStorage::for_test(temp.path().join("copied-child"));
        copied_storage.copy_snapshot_files = true;
        let copied = materialize_checkpoint_for_child(
            &restore,
            &copied_storage,
            &SnapshotRootDisk::Flat,
            &Default::default(),
            crate::test_support::DEFAULT_FS_STATE_LIMIT,
        )
        .await
        .unwrap();

        // The child's base links to its own copied closure, so the runtime reuses the root.
        let copied_closure = CheckpointClosure::open(
            &copied.restore.closure,
            Some(&checkpoint_root),
            crate::test_support::DEFAULT_FS_STATE_LIMIT,
        )
        .unwrap();
        assert_eq!(
            copied_closure
                .reused_disk_integrity(&copied.upper_layers[0].path)
                .unwrap(),
            Some(layer_integrity.root.clone())
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let source = std::fs::metadata(&source_layer).unwrap();
            let disk_base = std::fs::metadata(&copied_disk.upper_layers[0].path).unwrap();
            let staged =
                std::fs::metadata(copied.restore.closure.join("layers/layer_base.raw")).unwrap();
            let base = std::fs::metadata(&copied.upper_layers[0].path).unwrap();
            assert_ne!(disk_base.ino(), source.ino());
            assert_eq!(disk_base.permissions().mode() & 0o777, 0o600);
            assert_ne!(staged.ino(), source.ino());
            assert_eq!(staged.permissions().mode() & 0o777, 0o600);
            assert_eq!(base.ino(), staged.ino());
        }

        let materialized = materialize_checkpoint_for_child(
            &restore,
            &CreationStorage::for_test(&child),
            &SnapshotRootDisk::Flat,
            &Default::default(),
            crate::test_support::DEFAULT_FS_STATE_LIMIT,
        )
        .await
        .unwrap();
        std::fs::remove_dir_all(source).unwrap();

        // Both materialization policies must still open and validate the child's disk once the
        // original checkpoint is gone, including when the child owns an independent copy.
        for materialized in [copied, materialized] {
            assert_eq!(materialized.upper_layers.len(), 2);
            assert_eq!(materialized.upper_layers[0].format, "raw");
            assert_eq!(materialized.upper_layers[1].format, "qcow2");
            assert!(materialized.upper_layers[0].path.exists());
            assert!(materialized.upper_layers[1].path.exists());
            let reopened = CheckpointClosure::open(
                &materialized.restore.closure,
                Some(&checkpoint_root),
                crate::test_support::DEFAULT_FS_STATE_LIMIT,
            )
            .unwrap();
            assert_eq!(reopened.checkpoint().checkpoint_id, "checkpoint_test");
            assert_eq!(
                reopened
                    .reused_disk_integrity(&materialized.upper_layers[0].path)
                    .unwrap(),
                Some(layer_integrity.root.clone())
            );
            let integrity = sparse_file_integrity(&materialized.upper_layers[0].path).unwrap();
            assert_eq!(integrity.root, layer_integrity.root);
        }
    }
}
