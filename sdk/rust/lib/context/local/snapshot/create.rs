//! Local backend: Disk-only and full snapshot creation with source lifecycle preservation.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use chrono::Utc;
use microsandbox_image::checkpoint::{CheckpointClosure, ObjectId};
use microsandbox_image::snapshot::{
    CheckpointSnapshotState, DESCRIPTOR_FILENAME, DiskLayer, DiskLayerId, FileSnapshotState,
    ImageRef, LayerFileKind, LayerPayload, Manifest, SCHEMA, SnapshotCapture, SnapshotConsistency,
    SnapshotFormat, SnapshotId, SnapshotRootDisk, SnapshotScope, SnapshotState, layer_path,
};
use microsandbox_types::{VolumeMount, canonicalize_volume_mounts};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

use crate::context::LocalContext;
use crate::context::local::creation;
use crate::db::entity::sandbox as sandbox_entity;
use crate::sandbox::{RootDisk, SandboxConfig, SandboxStatus};
use crate::{
    MicrosandboxError, MicrosandboxResult, Operation, PublishedSnapshotArtifact,
    SnapshotArtifactKind, SnapshotSourceRecoveryError, UnsupportedReason,
};

use super::configuration_capture::{
    CapturedSandboxConfiguration, ExpectedConfigurationCapture, StoppedConfigurationCapture,
};
use super::copy::{copy_private_payload, private_staging};
use super::{Snapshot, SnapshotArchive, SnapshotConfig};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

pub(crate) const CHECKPOINT_DIRECTORY: &str = "checkpoint";

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

struct CapturedFullSnapshot {
    copy_files: bool,
    #[cfg(feature = "net")]
    sealed_ca: Option<Vec<u8>>,
    checkpoint_path: PathBuf,
    checkpoint_root: ObjectId,
    manifest: Manifest,
    labels: BTreeMap<String, String>,
    fs_state_limit: usize,
    source_recovery: Option<SnapshotSourceRecoveryError>,
    /// Release the operation-owned capture only after its contents have been consumed.
    _capture_cleanup: Option<ConsumedCapture>,
    /// Confined captures are adopted before parsing or publication; keep their private
    /// source alive through installed and archive output, including caller cancellation.
    #[cfg(target_os = "linux")]
    _adopted: Option<tempfile::TempDir>,
}

/// Admission mode is local control flow, not part of the portable capture configuration.
enum CaptureGroupMode {
    Legacy,
    New,
    Existing,
}

/// A complete operation-owned artifact, not yet a durable group member.
#[derive(Debug)]
struct StagedSnapshot {
    snapshot: Snapshot,
    image_cache_dir: Option<PathBuf>,
    source_recovery: Option<SnapshotSourceRecoveryError>,
}

/// The sequencer pins the source sandbox while detached workers still read its checkpoint.
struct CaptureStaging {
    directory: tempfile::TempDir,
    lineage: super::lineage::CaptureLineage,
}

/// Retain artifact staging and its enclosing capture directory through background work.
struct SnapshotStaging {
    directory: tempfile::TempDir,
    _capture: Option<Arc<CaptureStaging>>,
}

/// Non-identity publication options shared by the full-capture entry point.
#[derive(Clone, Copy)]
struct SnapshotDestination<'a> {
    name: &'a str,
    path: &'a Path,
    force: bool,
}

/// Descriptor metadata kept separate from physical disk-copy inputs.
struct FileSnapshotMetadata<'a> {
    image_reference: String,
    manifest_digest: String,
    source_sandbox: &'a str,
    root_disk: SnapshotRootDisk,
    user: Option<String>,
    /// Guest paths of source mounts whose host-side backing this snapshot does not carry.
    external_mounts: Vec<String>,
}

#[derive(Clone)]
struct SnapshotDiskSource {
    path: PathBuf,
    format: SnapshotFormat,
    /// Only a runtime-sealed generation supplies a reusable physical identity. A stopped
    /// mutable source gets a fresh identity even when its filename has not changed.
    sealed_layer_id: Option<DiskLayerId>,
}

/// Recovery failures retain their capture locator and never create this guard.
struct ConsumedCapture(PathBuf);

struct SnapshotDiskClosure {
    // Stopped root layers stay at their original paths. Keep the VM from starting while a
    // detached copy still reads them after its SDK caller cancels.
    _stopped_guard: Option<Arc<microsandbox_runtime::ipc::SandboxLifecycleGuard>>,
    copy_files: bool,
    /// Private capture evidence; never copied into portable metadata wholesale.
    configuration: Option<CapturedSandboxConfiguration>,
    sources: Vec<SnapshotDiskSource>,
    virtual_size: u64,
    /// A live capture owns immutable runtime staging until artifact publication completes.
    capture_root: Option<PathBuf>,
    owned_volumes: Vec<microsandbox_image::snapshot::OwnedVolumeCapture>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl CaptureStaging {
    fn new(parent: &Path, lineage: super::lineage::CaptureLineage) -> std::io::Result<Arc<Self>> {
        Ok(Arc::new(Self {
            directory: private_staging(parent, ".capture-", "")?,
            lineage,
        }))
    }

    fn path(&self) -> &Path {
        self.directory.path()
    }
}

impl SnapshotStaging {
    fn path(&self) -> &Path {
        self.directory.path()
    }
}

impl SnapshotDiskSource {
    fn artifact_layer_id(&self) -> MicrosandboxResult<DiskLayerId> {
        match &self.sealed_layer_id {
            Some(id) => Ok(id.clone()),
            None => DiskLayerId::new(format!("layer_{:032x}", rand::random::<u128>()))
                .map_err(|error| MicrosandboxError::SnapshotIntegrity(error.to_string())),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Drop for ConsumedCapture {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(&self.0)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(%error, "failed to remove consumed full capture directory");
        }
    }
}

impl Drop for SnapshotDiskClosure {
    fn drop(&mut self) {
        if let Some(path) = &self.capture_root
            && let Err(error) = std::fs::remove_dir_all(path)
        {
            tracing::warn!(%error, "failed to remove consumed disk-only capture staging");
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(super) async fn create_snapshot(
    local: &LocalContext,
    config: SnapshotConfig,
) -> MicrosandboxResult<Snapshot> {
    create_snapshot_expected(local, config, None).await
}

pub(super) async fn create_snapshot_expected(
    local: &LocalContext,
    config: SnapshotConfig,
    expected: Option<&crate::sandbox::SandboxId>,
) -> MicrosandboxResult<Snapshot> {
    create_snapshot_inner(local, config, CaptureGroupMode::Legacy, expected).await
}

/// Create a new history, never append through the group-creation API.
pub(super) async fn create_group(
    local: &LocalContext,
    config: SnapshotConfig,
    source_id: crate::sandbox::SandboxId,
) -> MicrosandboxResult<Snapshot> {
    create_snapshot_inner(local, config, CaptureGroupMode::New, Some(&source_id)).await
}

pub(super) async fn create_checkpoint(
    local: &LocalContext,
    mut config: SnapshotConfig,
) -> MicrosandboxResult<Snapshot> {
    let root = config
        .dest_dir
        .clone()
        .unwrap_or_else(|| local.snapshots_dir());
    let (group, source) = super::group::capture_source(
        local,
        &root,
        config.group.as_deref(),
        (!config.source_sandbox.is_empty()).then_some(config.source_sandbox.as_str()),
    )
    .await?;
    config.group = Some(group);
    config.source_sandbox = source;
    create_snapshot_inner(local, config, CaptureGroupMode::Existing, None).await
}

async fn create_snapshot_inner(
    local: &LocalContext,
    mut config: SnapshotConfig,
    mode: CaptureGroupMode,
    expected: Option<&crate::sandbox::SandboxId>,
) -> MicrosandboxResult<Snapshot> {
    if config.force {
        return Err(MicrosandboxError::InvalidConfig(
            "grouped snapshots are immutable; choose another member name or remove the existing member explicitly".into(),
        ));
    }
    let generated_name = config.name.is_empty();
    if generated_name {
        config.name = format!("msb-{:08x}", rand::random::<u32>());
    }
    validate_snapshot_name(&config.name)?;
    let lineage = super::lineage::begin(local, &config.source_sandbox).await?;
    // The source sequencer excludes removal/replacement through capture publication.
    if let Some(expected) = expected {
        let actual = crate::sandbox::SandboxId::local(lineage.sandbox_id());
        if *expected != actual {
            return Err(MicrosandboxError::SandboxReplaced {
                name: config.source_sandbox,
                expected: expected.to_string(),
                actual: actual.to_string(),
            });
        }
    }
    let root = config
        .dest_dir
        .take()
        .unwrap_or_else(|| local.snapshots_dir());
    let group_name = config
        .group
        .take()
        .unwrap_or_else(|| config.source_sandbox.clone());
    let source = super::source::Source::capture(
        local.db().await?.write(),
        lineage.sandbox_id(),
        &config.source_sandbox,
    )
    .await?;
    let (group_dir, reservation) = match mode {
        CaptureGroupMode::Existing => (
            super::group::ensure_checkpoint(&root, &group_name, source.clone()).await?,
            None,
        ),
        CaptureGroupMode::New => {
            let reservation =
                super::group::ensure_new_capture(&root, &group_name, source.clone()).await?;
            (reservation.directory().to_path_buf(), Some(reservation))
        }
        CaptureGroupMode::Legacy => (
            super::group::ensure_capture(&root, &group_name, source.clone()).await?,
            None,
        ),
    };
    super::publication::complete_batch(local.db().await?.write(), &group_dir).await?;
    let target = if reservation.is_none() {
        Some(super::group::CaptureTarget::admit(&group_dir, source).await?)
    } else {
        // Initial group reservation already retains writer ownership through capture.
        None
    };
    // Capture may continue while a group generation is exchanged. Its private staging
    // must therefore live beside the group, never inside the directory being replaced.
    let staging = CaptureStaging::new(&root, lineage)?;
    let name = config.name.clone();
    let source_sandbox = config.source_sandbox.clone();
    config.dest_dir = Some(staging.path().to_path_buf());
    let captured = capture_installed(local, config, &staging).await?;
    publish_snapshot_group(
        local,
        captured,
        staging,
        (group_dir, reservation, target),
        (name, generated_name),
        &source_sandbox,
    )
    .await
}

/// Source failure is reported only after the outer group and ancestry commit. Staging never
/// becomes the artifact locator, and source recovery does not cause a second capture or thaw.
async fn publish_snapshot_group(
    local: &LocalContext,
    captured: StagedSnapshot,
    staging: Arc<CaptureStaging>,
    (group_dir, reservation, target): (
        PathBuf,
        Option<super::group::CaptureReservation>,
        Option<super::group::CaptureTarget>,
    ),
    (name, generated_name): (String, bool),
    source_sandbox: &str,
) -> MicrosandboxResult<Snapshot> {
    let StagedSnapshot {
        snapshot: mut captured,
        image_cache_dir,
        source_recovery,
    } = captured;
    let published = async {
    staging.lineage.validate_source(local, source_sandbox).await?;
    // Ancestry belongs to the immutable descriptor, not to the group head or export base.
    captured.manifest.parent = staging.lineage.parent.clone();
    captured.digest = captured
        .manifest
        .digest()
        .map_err(|error| MicrosandboxError::SnapshotIntegrity(error.to_string()))?;
    let descriptor = captured
        .manifest
        .to_canonical_bytes()
        .map_err(|error| MicrosandboxError::SnapshotIntegrity(error.to_string()))?;
    crate::supervisor::seal_before_publication(captured.digest()).await?;
    write_descriptor(captured.path(), &descriptor).await?;
    if let Some(cache_dir) = image_cache_dir {
        super::cache_binding::write(captured.path(), captured.digest(), &cache_dir)?;
    }
    // Publication owns its staging and ancestry sequencer. Dropping an SDK future must not
    // release the source lock while a blocking group commit is still running in the background.
    let publication_db = local.db().await?.write().clone();
    let captured = tokio::spawn(async move {
        // A detached publisher owns the initial reservation even if its caller
        // cancels. Reuse admission instead of deadlocking on our own writer lease.
        let _reservation = reservation;
        let writer = match &_reservation {
            Some(reservation) => reservation.writer(),
            None => super::writer::WriterLease::acquire(&group_dir).await?,
        };
        if let Some(target) = target {
            target.validate(&group_dir).await?;
        }
        let destination = group_dir.join(captured.id().as_str());
        let _publication = microsandbox_image::storage_lease::StorageLease::shared_async(destination.clone()).await?;
        super::publication::prepare(
            &publication_db,
            &destination,
            captured.digest(),
            captured.manifest(),
            Some(captured.path()),
        ).await?;
        let update = publish_with_name_retry_admitted(
            &group_dir,
            staging.path(),
            captured.id(),
            name,
            generated_name,
            || format!("msb-{:08x}", rand::random::<u32>()),
            writer.clone(),
        ).await?;
        captured.path = group_dir.join(captured.id().as_str());
        super::publication::complete(&publication_db, captured.path(), captured.digest(), captured.manifest()).await?;
        captured.lease = Some(super::lease::reader_async(captured.path.clone()).await?);
        staging.lineage.commit(captured.id()).await?;
        tracing::info!(group = %update.group, head = ?update.head, reason = ?update.reason, "snapshot group publication");
        captured.head_update = Some(update);
        Ok::<_, MicrosandboxError>(captured)
    }).await.map_err(|error| MicrosandboxError::Runtime(format!("snapshot publication task: {error}")))??;
    Ok(captured)
    }.await;
    finish_capture(published, source_recovery, installed_artifact)
}

/// Retry generated local names against the same captured artifact; explicit names remain strict.
#[cfg(test)]
pub(super) async fn publish_with_name_retry(
    group_dir: &Path,
    staged: &Path,
    snapshot_id: &SnapshotId,
    name: String,
    generated_name: bool,
    next_name: impl FnMut() -> String,
) -> MicrosandboxResult<super::group::HeadUpdate> {
    let writer = super::writer::WriterLease::acquire(group_dir).await?;
    publish_with_name_retry_admitted(
        group_dir,
        staged,
        snapshot_id,
        name,
        generated_name,
        next_name,
        writer,
    )
    .await
}

async fn publish_with_name_retry_admitted(
    group_dir: &Path,
    staged: &Path,
    snapshot_id: &SnapshotId,
    mut name: String,
    generated_name: bool,
    mut next_name: impl FnMut() -> String,
    writer: super::writer::WriterLease,
) -> MicrosandboxResult<super::group::HeadUpdate> {
    loop {
        let aliases = BTreeMap::from([(snapshot_id.to_string(), name)]);
        match super::group::publish_admitted(
            group_dir,
            staged,
            &aliases,
            snapshot_id,
            writer.clone(),
        )
        .await
        {
            Err(MicrosandboxError::SnapshotAlreadyExists(_)) if generated_name => {
                // Alias conflicts are preflight errors: no staged payload was moved and the
                // descriptor's identity/ancestry remain unchanged, so no recapture is needed.
                name = next_name();
            }
            result => return result,
        }
    }
}

/// Build a complete artifact in operation-owned staging; group publication happens afterward.
async fn capture_installed(
    local: &LocalContext,
    config: SnapshotConfig,
    group: &Arc<CaptureStaging>,
) -> MicrosandboxResult<StagedSnapshot> {
    let lineage = &group.lineage;
    let total_started = Instant::now();
    let SnapshotConfig {
        name,
        guest_flush,
        group: _,
        dest_dir,
        source_sandbox,
        labels,
        force,
        record_integrity,
        full,
    } = config;

    // Validate the destination before anything else so name errors surface
    // ahead of sandbox lookups and no work happens for an invalid target.
    let dest_dir = resolve_destination(local, &name, dest_dir)?;
    if dest_dir.exists() && !force {
        return Err(MicrosandboxError::SnapshotAlreadyExists(
            dest_dir.display().to_string(),
        ));
    }

    let db = local.db().await?.read();

    // Look up the sandbox row + parse its persisted config.
    let model = microsandbox_db::catalog::sandbox_query(db)
        .await?
        .filter(sandbox_entity::Column::Name.eq(&source_sandbox))
        .one(db)
        .await?
        .ok_or_else(|| MicrosandboxError::SandboxNotFound(source_sandbox.clone()))?;

    if model.id != lineage.sandbox_id() {
        return Err(MicrosandboxError::InvalidConfig(
            "source sandbox changed before snapshot capture".into(),
        ));
    }
    if full {
        let source_config: SandboxConfig = serde_json::from_str(&model.config)?;
        let mut captured = create_full_snapshot(
            local,
            group,
            SnapshotDestination {
                name: &name,
                path: &dest_dir,
                force,
            },
            &source_sandbox,
            labels,
            model,
            record_integrity,
            guest_flush,
            lineage,
        )
        .await?;
        captured.image_cache_dir = snapshot_cache_dir(local, &source_config)
            .map_err(|error| capture_publication_failure(error, captured.source_recovery.take()))?;
        return Ok(captured);
    }

    if model.status == SandboxStatus::Draining {
        return Err(MicrosandboxError::SnapshotSandboxRunning(
            source_sandbox.clone(),
        ));
    }

    // Resident runtimes own the lifecycle lock and serialize the disk cut through control.
    // Stopped copies acquire it here; the SDK never reads a live writable head.
    let live = matches!(model.status, SandboxStatus::Running | SandboxStatus::Paused);
    let _lifecycle_guard = if live {
        None
    } else {
        Some(Arc::new(
            crate::runtime::acquire_sandbox_lifecycle_guard(
                &local.config().run_dir(),
                &source_sandbox,
                std::time::Duration::from_secs(5),
            )
            .await?,
        ))
    };
    let current = sandbox_entity::Entity::find()
        .filter(sandbox_entity::Column::Name.eq(&source_sandbox))
        .one(local.db().await?.read())
        .await?
        .ok_or_else(|| MicrosandboxError::SandboxNotFound(source_sandbox.clone()))?;
    if current.id != model.id
        || current.status == SandboxStatus::Draining
        || live
            != matches!(
                current.status,
                SandboxStatus::Running | SandboxStatus::Paused
            )
    {
        return Err(MicrosandboxError::SnapshotSandboxRunning(
            source_sandbox.clone(),
        ));
    }

    let sandbox_config: SandboxConfig = serde_json::from_str(&current.config)?;
    creation::require_complete(db, current.id, &source_sandbox).await?;
    LocalContext::validate_completed_restore(&sandbox_config)?;

    // Only OCI-rooted sandboxes can be snapshotted today; non-OCI
    // rootfs (passthrough, disk-image-rootfs) are out of scope.
    let manifest_digest_str = sandbox_config.manifest_digest.clone().ok_or_else(|| {
        MicrosandboxError::InvalidConfig(format!(
            "sandbox '{source_sandbox}' has no OCI image pinned; only OCI-rooted sandboxes can be snapshotted"
        ))
    })?;
    let image_reference = oci_reference_string(&sandbox_config)?;

    let root_disk = snapshot_root_disk(sandbox_config.spec.image.oci_root_disk(), &source_sandbox)?;
    if matches!(root_disk, SnapshotRootDisk::Tmpfs { .. }) {
        return Err(MicrosandboxError::InvalidConfig(format!(
            "sandbox '{source_sandbox}' uses a tmpfs root disk, whose writable state exists only in a running full snapshot"
        )));
    }

    let sandbox_dir = local.sandboxes_dir().join(&source_sandbox);
    let disk = Arc::new(
        capture_disk_source(
            local,
            &sandbox_dir,
            &source_sandbox,
            current.id,
            current.status,
            &root_disk,
            &sandbox_config.spec.mounts,
            _lifecycle_guard.clone(),
            guest_flush,
        )
        .await?,
    );
    let source_configuration = &sandbox_config;
    let captured_config = disk
        .configuration
        .as_ref()
        .map(CapturedSandboxConfiguration::configuration);
    let sandbox_config = captured_config.unwrap_or(source_configuration);
    if sandbox_config.manifest_digest != source_configuration.manifest_digest
        || oci_reference_string(sandbox_config)? != image_reference
        || snapshot_root_disk(sandbox_config.spec.image.oci_root_disk(), &source_sandbox)?
            != root_disk
    {
        return Err(MicrosandboxError::SnapshotIntegrity(
            "captured configuration disagrees with the selected source image or root disk".into(),
        ));
    }

    // Stage the artifact in a sibling directory, so a failed create never
    // leaves a partial artifact at the destination (which would poison
    // retries with SnapshotAlreadyExists) and a force overwrite only
    // removes the old artifact after the new one is complete.
    let parent_dir = dest_dir
        .parent()
        .ok_or_else(|| {
            MicrosandboxError::InvalidConfig(format!(
                "snapshot destination has no parent directory: {}",
                dest_dir.display()
            ))
        })?
        .to_path_buf();
    // The capture group already owns this parent; never queue a mkdir that can outlive it.
    let staging = Arc::new(SnapshotStaging {
        directory: private_staging(&parent_dir, &format!(".{name}."), ".staging")?,
        _capture: Some(group.clone()),
    });
    let staging_dir = staging.path().to_path_buf();

    let labels: BTreeMap<_, _> = labels.into_iter().collect();
    let artifact_started = Instant::now();
    let external_mounts = captured_external_mounts(&current, captured_config)?;
    let built = build_artifact(
        &staging,
        &disk,
        &labels,
        record_integrity,
        FileSnapshotMetadata {
            image_reference,
            manifest_digest: manifest_digest_str,
            source_sandbox: &source_sandbox,
            root_disk,
            user: sandbox_config.spec.runtime.user.clone(),
            external_mounts,
        },
    )
    .await;
    let (digest, manifest) = match built {
        Ok(v) => v,
        Err(e) => {
            let _ = tokio::fs::remove_dir_all(&staging_dir).await;
            return Err(e);
        }
    };
    let image_cache_dir = snapshot_cache_dir(local, source_configuration)?;
    let artifact_build_us = artifact_started.elapsed().as_micros();

    let promote_started = Instant::now();
    promote_snapshot_directory(&staging, &dest_dir, force).await?;
    let promote_us = promote_started.elapsed().as_micros();

    tracing::info!(
        target: "microsandbox_checkpoint_timing",
        operation = "snapshot_create_installed_disk",
        source_sandbox,
        total_us = total_started.elapsed().as_micros(),
        artifact_build_us,
        promote_us,
        "disk snapshot creation timing"
    );

    Ok(StagedSnapshot {
        snapshot: Snapshot::from_parts(dest_dir, digest, manifest, labels),
        image_cache_dir,
        source_recovery: None,
    })
}

fn snapshot_cache_dir(
    local: &LocalContext,
    config: &SandboxConfig,
) -> MicrosandboxResult<Option<PathBuf>> {
    let override_dir = config.image_cache_dir.as_deref();
    if local.is_default_image_cache_dir(override_dir) {
        return Ok(None);
    }
    local.resolve_image_cache_dir(override_dir).map(Some)
}

/// Capture one running sandbox into an installed composite-checkpoint snapshot.
// The capture inputs are kept separate because each has a distinct lifecycle or publication role.
#[allow(clippy::too_many_arguments)]
async fn create_full_snapshot(
    local: &LocalContext,
    group: &Arc<CaptureStaging>,
    destination: SnapshotDestination<'_>,
    source_sandbox: &str,
    labels: Vec<(String, String)>,
    model: sandbox_entity::Model,
    record_integrity: bool,
    guest_flush: microsandbox_types::GuestFlush,
    lineage: &super::lineage::CaptureLineage,
) -> MicrosandboxResult<StagedSnapshot> {
    let dest_dir = destination.path;
    let total_started = Instant::now();
    let parent_dir = dest_dir
        .parent()
        .ok_or_else(|| {
            MicrosandboxError::InvalidConfig(format!(
                "snapshot destination has no parent directory: {}",
                dest_dir.display()
            ))
        })?
        .to_path_buf();
    // The capture group already owns this parent; never queue a mkdir that can outlive it.
    let capture_started = Instant::now();
    // The runtime owns capture and recovery even if this client disappears. Do not allocate an
    // artifact staging directory while waiting for it: there is nothing to stage until capture
    // succeeds. The guard also removes partial materialization on ordinary errors/cancellation.
    let captured = capture_full_snapshot(
        local,
        source_sandbox,
        labels,
        model,
        record_integrity,
        guest_flush,
        lineage,
    )
    .await?;
    let capture_us = capture_started.elapsed().as_micros();
    stage_full_snapshot(
        destination,
        Some(group.clone()),
        source_sandbox,
        captured,
        parent_dir,
        total_started,
        capture_us,
    )
    .await
}

/// Materialize a validated capture without exposing its operation-owned path as publication.
async fn stage_full_snapshot(
    destination: SnapshotDestination<'_>,
    group: Option<Arc<CaptureStaging>>,
    source_sandbox: &str,
    mut captured: CapturedFullSnapshot,
    parent_dir: PathBuf,
    total_started: Instant,
    capture_us: u128,
) -> MicrosandboxResult<StagedSnapshot> {
    let SnapshotDestination {
        name,
        path: dest_dir,
        force,
    } = destination;
    let source_recovery = captured.source_recovery.take();
    let copy_files = captured.copy_files;
    // Recovery belongs to the source, not to the immutable artifact. Carry it through staging
    // until the outer publisher owns the final group member and its ancestry cursor.
    let published = async {
        let staging = Arc::new(SnapshotStaging {
            directory: private_staging(&parent_dir, &format!(".{name}."), ".staging")?,
            _capture: group,
        });
        let staging_dir = staging.path().to_path_buf();
        let checkpoint_source = captured.checkpoint_path.clone();
        let checkpoint_destination = staging_dir.join(CHECKPOINT_DIRECTORY);
        let materialize_started = Instant::now();
        let staging = copy_capture_into_staging(
            staging,
            captured._capture_cleanup.take(),
            move |destination| {
                materialize_checkpoint_closure(
                    &checkpoint_source,
                    &destination.join(CHECKPOINT_DIRECTORY),
                    copy_files,
                )
                .map_err(Into::into)
            },
        )
        .await?;
        let materialize_us = materialize_started.elapsed().as_micros();
        let closure_verify_started = Instant::now();
        CheckpointClosure::open(
            &checkpoint_destination,
            Some(&captured.checkpoint_root),
            captured.fs_state_limit,
        )
        .map_err(|error| MicrosandboxError::SnapshotIntegrity(error.to_string()))?;
        let closure_verify_us = closure_verify_started.elapsed().as_micros();
        let metadata_started = Instant::now();
        super::metadata::write(&staging_dir, &captured.labels).await?;
        let descriptor = captured
            .manifest
            .to_canonical_bytes()
            .map_err(|error| MicrosandboxError::SnapshotIntegrity(error.to_string()))?;
        let digest = captured
            .manifest
            .digest()
            .map_err(|error| MicrosandboxError::SnapshotIntegrity(error.to_string()))?;
        #[cfg(feature = "net")]
        if let Some(sealed) = &captured.sealed_ca {
            microsandbox_runtime::checkpoint::tls_receipt::write_staged(&staging_dir, sealed)
                .map_err(MicrosandboxError::Runtime)?;
        }
        if let Err(error) = write_descriptor(&staging_dir, &descriptor).await {
            let _ = tokio::fs::remove_dir_all(&staging_dir).await;
            return Err(error);
        }
        let metadata_descriptor_us = metadata_started.elapsed().as_micros();

        let promote_started = Instant::now();
        promote_snapshot_directory(&staging, dest_dir, force).await?;
        let promote_us = promote_started.elapsed().as_micros();
        tracing::info!(
            target: "microsandbox_checkpoint_timing",
            operation = "snapshot_create_installed_full",
            source_sandbox,
            total_us = total_started.elapsed().as_micros(),
            capture_us,
            materialize_us,
            closure_verify_us,
            metadata_descriptor_us,
            promote_us,
            "installed full snapshot creation timing"
        );
        Ok(Snapshot::from_parts(
            dest_dir.to_path_buf(),
            digest,
            captured.manifest,
            captured.labels,
        ))
    }
    .await;
    match published {
        Ok(snapshot) => Ok(StagedSnapshot {
            snapshot,
            image_cache_dir: None,
            source_recovery,
        }),
        Err(error) => Err(capture_publication_failure(error, source_recovery)),
    }
}

/// A cancelled waiter cannot revoke the source, staging, or enclosing capture while copying.
/// The staging owner also pins source lineage until the detached blocking worker finishes.
async fn copy_capture_into_staging(
    staging: Arc<SnapshotStaging>,
    cleanup: Option<ConsumedCapture>,
    copy: impl FnOnce(&Path) -> MicrosandboxResult<()> + Send + 'static,
) -> MicrosandboxResult<Arc<SnapshotStaging>> {
    tokio::task::spawn_blocking(move || {
        let _cleanup = cleanup;
        copy(staging.path())?;
        Ok(staging)
    })
    .await
    .map_err(|error| MicrosandboxError::Custom(format!("checkpoint copy task: {error}")))?
}

/// Capture a disk or full snapshot directly into an archive without creating
/// an installed artifact directory or index row.
pub(super) async fn create_snapshot_archive(
    local: &LocalContext,
    config: SnapshotConfig,
    out: &Path,
    plain_tar: bool,
) -> MicrosandboxResult<SnapshotArchive> {
    let total_started = Instant::now();
    let SnapshotConfig {
        mut name,
        guest_flush,
        group,
        dest_dir,
        source_sandbox,
        labels,
        force,
        record_integrity,
        full,
    } = config;
    if dest_dir.is_some() || group.is_some() {
        return Err(MicrosandboxError::InvalidConfig(
            "direct archive capture does not install a group; omit group and dest_dir".into(),
        ));
    }
    if name.is_empty() {
        name = format!("msb-{:08x}", rand::random::<u32>());
    }
    validate_snapshot_name(&name)?;
    let lineage = super::lineage::begin(local, &source_sandbox).await?;
    let db = local.db().await?.read();
    let model = sandbox_entity::Entity::find()
        .filter(sandbox_entity::Column::Name.eq(&source_sandbox))
        .one(db)
        .await?
        .ok_or_else(|| MicrosandboxError::SandboxNotFound(source_sandbox.clone()))?;
    if model.id != lineage.sandbox_id() {
        return Err(MicrosandboxError::InvalidConfig(
            "source sandbox changed before snapshot capture".into(),
        ));
    }
    if full {
        let capture_started = Instant::now();
        let mut captured = capture_full_snapshot(
            local,
            &source_sandbox,
            labels,
            model,
            record_integrity,
            guest_flush,
            &lineage,
        )
        .await?;
        lineage
            .validate_source(local, &source_sandbox)
            .await
            .map_err(|error| capture_publication_failure(error, captured.source_recovery.take()))?;
        captured.manifest.parent = lineage.parent.clone();
        let capture_us = capture_started.elapsed().as_micros();
        return publish_full_archive(
            SnapshotDestination {
                name: &name,
                path: out,
                force,
            },
            &source_sandbox,
            captured,
            lineage,
            plain_tar,
            total_started,
            capture_us,
        )
        .await;
    }
    if model.status == SandboxStatus::Draining {
        return Err(MicrosandboxError::SnapshotSandboxRunning(source_sandbox));
    }
    let live = matches!(model.status, SandboxStatus::Running | SandboxStatus::Paused);
    let _lifecycle_guard = if live {
        None
    } else {
        Some(Arc::new(
            crate::runtime::acquire_sandbox_lifecycle_guard(
                &local.config().run_dir(),
                &source_sandbox,
                std::time::Duration::from_secs(5),
            )
            .await?,
        ))
    };
    let current = sandbox_entity::Entity::find()
        .filter(sandbox_entity::Column::Name.eq(&source_sandbox))
        .one(local.db().await?.read())
        .await?
        .ok_or_else(|| MicrosandboxError::SandboxNotFound(source_sandbox.clone()))?;
    if current.id != model.id
        || current.status == SandboxStatus::Draining
        || live
            != matches!(
                current.status,
                SandboxStatus::Running | SandboxStatus::Paused
            )
    {
        return Err(MicrosandboxError::SnapshotSandboxRunning(source_sandbox));
    }

    let sandbox_config: SandboxConfig = serde_json::from_str(&current.config)?;
    creation::require_complete(db, current.id, &source_sandbox).await?;
    LocalContext::validate_completed_restore(&sandbox_config)?;

    let manifest_digest = sandbox_config.manifest_digest.clone().ok_or_else(|| {
        MicrosandboxError::InvalidConfig(
            "only OCI-rooted sandboxes with a pinned image can be snapshotted".into(),
        )
    })?;
    let image_reference = oci_reference_string(&sandbox_config)?;
    let root_disk = snapshot_root_disk(sandbox_config.spec.image.oci_root_disk(), &source_sandbox)?;
    if matches!(root_disk, SnapshotRootDisk::Tmpfs { .. }) {
        return Err(MicrosandboxError::InvalidConfig(format!(
            "sandbox '{source_sandbox}' uses a tmpfs root disk, whose writable state exists only in a running full snapshot"
        )));
    }
    let sandbox_dir = local.sandboxes_dir().join(&source_sandbox);
    let disk = capture_disk_source(
        local,
        &sandbox_dir,
        &source_sandbox,
        current.id,
        current.status,
        &root_disk,
        &sandbox_config.spec.mounts,
        _lifecycle_guard.clone(),
        guest_flush,
    )
    .await?;
    let source_configuration = &sandbox_config;
    let captured_config = disk
        .configuration
        .as_ref()
        .map(CapturedSandboxConfiguration::configuration);
    let sandbox_config = captured_config.unwrap_or(source_configuration);
    if sandbox_config.manifest_digest != source_configuration.manifest_digest
        || oci_reference_string(sandbox_config)? != image_reference
        || snapshot_root_disk(sandbox_config.spec.image.oci_root_disk(), &source_sandbox)?
            != root_disk
    {
        return Err(MicrosandboxError::SnapshotIntegrity(
            "captured configuration disagrees with the selected source image or root disk".into(),
        ));
    }
    lineage.validate_source(local, &source_sandbox).await?;
    let integrity_started = Instant::now();
    let integrities = vec![None; disk.sources.len()];
    let labels: BTreeMap<_, _> = labels.into_iter().collect();
    let mut manifest = new_file_manifest(
        &disk,
        integrities,
        image_reference,
        manifest_digest,
        &source_sandbox,
        root_disk,
    )?;
    manifest.parent = lineage.parent.clone();
    manifest.set_restore_defaults(microsandbox_image::snapshot::RestoreDefaults {
        user: sandbox_config.spec.runtime.user.clone(),
    })?;
    let external_mounts = captured_external_mounts(&current, captured_config)?;
    manifest.set_external_mounts(external_mounts)?;
    if record_integrity && let SnapshotState::File(file) = &mut manifest.state {
        for index in 0..file.layers.len() {
            let source = &disk.sources[index].path;
            let prefix = if index > 0 {
                let backing = layer_path(
                    &file.layers[index - 1].layer_id,
                    file.layers[index - 1].format,
                );
                microsandbox_image::checkpoint::relocated_qcow2_header(source, &backing)?
            } else {
                Vec::new()
            };
            file.layers[index].payload.integrity =
                Some(super::verify::compute_merkle_integrity_with_prefix(source, prefix).await?);
        }
    }
    let integrity_us = integrity_started.elapsed().as_micros();
    let digest = manifest
        .digest()
        .map_err(|error| MicrosandboxError::SnapshotIntegrity(error.to_string()))?;
    crate::supervisor::seal_before_publication(&digest).await?;
    let archive_started = Instant::now();
    let source_paths = disk
        .sources
        .iter()
        .map(|source| source.path.clone())
        .collect::<Vec<_>>();
    let owned_out = out.to_path_buf();
    let logical_bytes = disk.virtual_size;
    let (manifest, labels) = tokio::spawn(async move {
        // A stopped disk remains locked and a live immutable cut remains pinned until the
        // background writer finishes, even if the caller stops awaiting this operation.
        let _disk = disk;
        let _lifecycle_guard = _lifecycle_guard;
        super::archive::save_direct_file_snapshot(
            &manifest,
            &labels,
            &name,
            &source_paths,
            _disk.capture_root.as_deref(),
            &owned_out,
            plain_tar,
            force,
        )
        .await?;
        lineage.commit(&manifest.snapshot_id).await?;
        Ok::<_, MicrosandboxError>((manifest, labels))
    })
    .await
    .map_err(|error| {
        MicrosandboxError::Runtime(format!("snapshot archive publication: {error}"))
    })??;
    let archive_us = archive_started.elapsed().as_micros();
    tracing::info!(
        target: "microsandbox_checkpoint_timing",
        operation = "snapshot_create_archive_disk",
        source_sandbox,
        plain_tar,
        record_integrity,
        logical_bytes,
        total_us = total_started.elapsed().as_micros(),
        integrity_us,
        archive_us,
        "direct disk snapshot archive timing"
    );
    Ok(SnapshotArchive::from_parts(
        out.to_path_buf(),
        digest,
        manifest,
        labels,
    ))
}

/// Publish the archive before surfacing source recovery failure, just like installed capture.
async fn publish_full_archive(
    destination: SnapshotDestination<'_>,
    source_sandbox: &str,
    mut captured: CapturedFullSnapshot,
    lineage: super::lineage::CaptureLineage,
    plain_tar: bool,
    total_started: Instant,
    capture_us: u128,
) -> MicrosandboxResult<SnapshotArchive> {
    let SnapshotDestination {
        name,
        path: out,
        force,
    } = destination;
    let source_recovery = captured.source_recovery.take();
    let published = async {
        let digest = captured
            .manifest
            .digest()
            .map_err(|error| MicrosandboxError::SnapshotIntegrity(error.to_string()))?;
        crate::supervisor::seal_before_publication(&digest).await?;
        let archive_started = Instant::now();
        let name = name.to_owned();
        let owned_out = out.to_path_buf();
        // Keep both the immutable input and source sequencer alive when the caller cancels its
        // wait. The archive writer and cursor publication still complete in their original order.
        let captured = tokio::spawn(async move {
            super::archive::save_direct_checkpoint_snapshot(
                &captured.manifest,
                &captured.labels,
                &name,
                &captured.checkpoint_path,
                &owned_out,
                plain_tar,
                force,
                captured.fs_state_limit,
            )
            .await?;
            lineage.commit(&captured.manifest.snapshot_id).await?;
            Ok::<_, MicrosandboxError>(captured)
        })
        .await
        .map_err(|error| {
            MicrosandboxError::Runtime(format!("snapshot archive publication: {error}"))
        })??;
        let archive_us = archive_started.elapsed().as_micros();
        tracing::info!(
            target: "microsandbox_checkpoint_timing",
            operation = "snapshot_create_archive_full",
            source_sandbox, plain_tar, total_us = total_started.elapsed().as_micros(),
            capture_us, archive_us, "direct full snapshot archive timing"
        );
        Ok(SnapshotArchive::from_parts(
            out.to_path_buf(),
            digest,
            captured.manifest,
            captured.labels,
        ))
    }
    .await;
    finish_capture(published, source_recovery, |archive| {
        PublishedSnapshotArtifact {
            kind: SnapshotArtifactKind::Archive,
            path: archive.path().to_path_buf(),
            snapshot_id: archive.id().to_string(),
            digest: archive.descriptor_digest().to_string(),
            head_update: None,
        }
    })
}

/// The expected path is derived from the selected local source, never an arbitrary runtime path.
fn consumed_capture(
    expected: PathBuf,
    returned: &Path,
    recovery_failed: bool,
) -> Option<ConsumedCapture> {
    (!recovery_failed && returned == expected).then(|| ConsumedCapture(expected))
}

/// Capture and validate runtime-owned checkpoint state without choosing its final representation.
///
/// Installed snapshots and direct archives share this boundary so both publish byte-for-byte the
/// same descriptor and checkpoint closure.
async fn capture_full_snapshot(
    local: &LocalContext,
    source_sandbox: &str,
    labels: Vec<(String, String)>,
    model: sandbox_entity::Model,
    record_integrity: bool,
    guest_flush: microsandbox_types::GuestFlush,
    _lineage: &super::lineage::CaptureLineage,
) -> MicrosandboxResult<CapturedFullSnapshot> {
    if model.status != SandboxStatus::Running {
        return Err(MicrosandboxError::unsupported(
            Operation::SnapshotOps,
            UnsupportedReason::NotAvailable("full snapshots require a running sandbox".into()),
        ));
    }
    crate::runtime::protected_state::require_running(local, source_sandbox)?;
    let sandbox_config: SandboxConfig = serde_json::from_str(&model.config)?;
    LocalContext::validate_completed_restore(&sandbox_config)?;
    let manifest_digest = sandbox_config.manifest_digest.clone().ok_or_else(|| {
        MicrosandboxError::InvalidConfig(format!(
            "sandbox '{source_sandbox}' has no OCI image pinned; full snapshots require an OCI root"
        ))
    })?;
    let image_reference = oci_reference_string(&sandbox_config)?;
    let root_disk = snapshot_root_disk(sandbox_config.spec.image.oci_root_disk(), source_sandbox)?;

    let checkpoint_id = format!("checkpoint_{:032x}", rand::random::<u128>());
    #[cfg(target_os = "linux")]
    let independent_budget =
        if crate::runtime::protected_state::has_jail_history(local, source_sandbox).await? {
            let limits = crate::sandbox::branch_scoped::admission_limits(
                &sandbox_config,
                &local.sandboxes_dir().join(source_sandbox),
                local.config().fs_state_limit(),
            )?;
            Some(
                limits
                    .bytes
                    .checked_add(u64::from(limits.memory_mib) * 1024 * 1024)
                    .ok_or_else(|| {
                        MicrosandboxError::SnapshotIntegrity("capture budget overflow".into())
                    })?,
            )
        } else {
            None
        };
    let session = local.require_control_session(source_sandbox).await?;
    let configuration =
        ExpectedConfigurationCapture::prepare(local, source_sandbox, &session).await?;
    let outcome = session
        .create_checkpoint(
            checkpoint_id.clone(),
            record_integrity,
            guest_flush,
            configuration.is_some(),
        )
        .await?;
    #[allow(unused_mut)]
    let mut checkpoint = outcome.checkpoint;
    let capture_cleanup = consumed_capture(
        local
            .sandboxes_dir()
            .join(source_sandbox)
            .join("checkpoints")
            .join(&checkpoint_id),
        &checkpoint.path,
        outcome.recovery_error.is_some(),
    );
    let fs_state_limit = local.config().fs_state_limit();
    #[cfg(target_os = "linux")]
    let adopted = if let Some(bytes) = independent_budget {
        use std::os::fd::AsFd;
        let sandbox = local.sandboxes_dir().join(source_sandbox);
        let relative = Path::new("checkpoints").join(&checkpoint_id);
        if checkpoint.path != sandbox.join(&relative) {
            return Err(MicrosandboxError::SnapshotIntegrity(
                "jailed checkpoint escaped its admitted output".into(),
            ));
        }
        let root = super::independent::open_root(&sandbox)?;
        let source = microsandbox_utils::inode_links::open_beneath(
            root.as_fd(),
            &relative,
            libc::O_RDONLY | libc::O_DIRECTORY,
        )?;
        let staging = tempfile::Builder::new()
            .prefix(".captured-checkpoint-")
            .tempdir_in(local.sandboxes_dir())?;
        // The worker owns the output and source pin until bounded I/O finishes, even if
        // the caller disappears. Runtime-returned paths never authorize host traversal.
        let staging = tokio::task::spawn_blocking(move || -> std::io::Result<_> {
            super::independent::copy_closure(
                &source,
                staging.path(),
                &["objects", "layers", "owned", "checkpoint.json"],
                bytes,
                true,
            )?;
            Ok(staging)
        })
        .await
        .map_err(|error| MicrosandboxError::Runtime(format!("checkpoint adoption: {error}")))??;
        checkpoint.path = staging.path().to_path_buf();
        Some(staging)
    } else {
        None
    };
    let validated = (|| {
        if checkpoint.checkpoint_id != checkpoint_id {
            return Err(MicrosandboxError::SnapshotIntegrity(
                "runtime returned a checkpoint for another capture attempt".into(),
            ));
        }
        let checkpoint_root = ObjectId::new(&checkpoint.checkpoint_root)
            .map_err(|error| MicrosandboxError::SnapshotIntegrity(error.to_string()))?;
        let closure =
            CheckpointClosure::open(&checkpoint.path, Some(&checkpoint_root), fs_state_limit)
                .map_err(|error| MicrosandboxError::SnapshotIntegrity(error.to_string()))?;
        if closure.checkpoint().checkpoint_id != checkpoint_id {
            return Err(MicrosandboxError::SnapshotIntegrity(
                "runtime checkpoint closure has another capture identity".into(),
            ));
        }
        let captured_configuration = configuration
            .map(|expected| {
                expected.read(
                    &checkpoint_id,
                    &format!("full:{}", checkpoint.checkpoint_root),
                    checkpoint.configuration.as_ref(),
                )
            })
            .transpose()?
            .flatten();
        let sandbox_config = captured_configuration
            .as_ref()
            .map(CapturedSandboxConfiguration::configuration)
            .unwrap_or(&sandbox_config);
        // Existing metadata projections can use confirmed source values now. The complete
        // portable projection is separate and must never serialize this private config.
        if sandbox_config.manifest_digest.as_ref() != Some(&manifest_digest)
            || oci_reference_string(sandbox_config)? != image_reference
            || snapshot_root_disk(sandbox_config.spec.image.oci_root_disk(), source_sandbox)?
                != root_disk
        {
            return Err(MicrosandboxError::SnapshotIntegrity(
                "captured configuration disagrees with the selected source image or root disk"
                    .into(),
            ));
        }
        validate_owned_inventory(
            &sandbox_config.spec.mounts,
            &closure.checkpoint().owned_volumes,
        )?;

        let snapshot_id = SnapshotId::new(format!("snap_{:032x}", rand::random::<u128>()))
            .map_err(|error| MicrosandboxError::SnapshotIntegrity(error.to_string()))?;
        // The database follows live resize targets; it cannot describe the original RAM map.
        // Use the runtime-owned geometry bound to this exact checkpoint instead.
        let geometry = closure.checkpoint().geometry;
        let requirements_summary = BTreeMap::from([
            (
                "architecture".into(),
                serde_json::Value::String(closure.checkpoint().architecture.clone()),
            ),
            (
                "device_count".into(),
                serde_json::Value::from(closure.checkpoint().devices.len() as u64),
            ),
            (
                "memory_bytes".into(),
                serde_json::Value::from(checkpoint.memory_logical_bytes),
            ),
            ("vcpus".into(), serde_json::Value::from(geometry.vcpus)),
            (
                "max_vcpus".into(),
                serde_json::Value::from(geometry.max_vcpus),
            ),
            (
                "memory_mib".into(),
                serde_json::Value::from(geometry.memory_mib),
            ),
            (
                "max_memory_mib".into(),
                serde_json::Value::from(geometry.max_memory_mib),
            ),
        ]);
        let mut manifest = Manifest {
            schema: SCHEMA.into(),
            snapshot_id,
            scope: SnapshotScope::Full,
            state: SnapshotState::Checkpoint(CheckpointSnapshotState {
                checkpoint_id: checkpoint_id.clone(),
                checkpoint_root: checkpoint.checkpoint_root.clone(),
                restore_intents: vec!["clone".into(), "resume".into()],
                requirements_summary,
            }),
            capture: SnapshotCapture {
                created_at: Utc::now().to_rfc3339(),
                source_lineage: Some(source_sandbox.into()),
                source_checkpoint: Some(checkpoint_id.clone()),
                consistency: SnapshotConsistency::ApplicationConsistent,
            },
            image: ImageRef {
                reference: image_reference,
                manifest_digest,
            },
            root_disk,
            parent: None,
            requires: Vec::new(),
            extensions: BTreeMap::new(),
        };
        manifest.set_restore_defaults(microsandbox_image::snapshot::RestoreDefaults {
            user: sandbox_config.spec.runtime.user.clone(),
        })?;
        // Captured execution carries its own guest timeline; keep the source's clock policy
        // so restores do not step that timeline to host time unless they ask to.
        manifest.set_guest_clock(sandbox_config.spec.runtime.guest_clock.unwrap_or_default())?;
        manifest.set_owned_volumes(closure.checkpoint().owned_volumes.clone())?;
        manifest
            .validate()
            .map_err(|error| MicrosandboxError::SnapshotIntegrity(error.to_string()))?;
        #[cfg(feature = "net")]
        let sealed_ca = match &sandbox_config.spec.network.tls {
            Some(tls) if tls.enabled => microsandbox_runtime::checkpoint::tls_receipt::capture(
                &local.config().home(),
                model.id,
                &tls.intercept_ca,
                &closure.checkpoint().resources,
                &checkpoint.checkpoint_root,
            )
            .map_err(MicrosandboxError::Runtime)?,
            _ => None,
        };
        Ok((
            CapturedFullSnapshot {
                copy_files: local.config().copy_snapshot_files(),
                #[cfg(feature = "net")]
                sealed_ca,
                source_recovery: outcome.recovery_error.as_ref().map(|detail| {
                    SnapshotSourceRecoveryError {
                        source_sandbox: source_sandbox.into(),
                        checkpoint_id,
                        checkpoint_root: checkpoint.checkpoint_root,
                        checkpoint_path: checkpoint.path.clone(),
                        artifact: None,
                        detail: detail.clone(),
                        publication_error: None,
                    }
                }),
                _capture_cleanup: capture_cleanup,
                checkpoint_path: checkpoint.path,
                checkpoint_root,
                manifest,
                labels: labels.into_iter().collect(),
                fs_state_limit,
                #[cfg(target_os = "linux")]
                _adopted: adopted,
            },
            closure,
        ))
    })();
    let (captured, _closure) = validated
        .map_err(|error| capture_validation_failure(error, outcome.recovery_error.as_deref()))?;
    #[cfg(target_os = "linux")]
    if captured.source_recovery.is_none()
        && let Err(error) = session
            .warm_captured_memory(local, source_sandbox, _closure, _lineage.clone())
            .await
    {
        // Source execution is already recovered and the artifact is valid. Host cache failure
        // affects only optional acceleration, exactly as it did in the direct runtime.
        tracing::warn!(%error, "checkpoint published without memory cache acceleration");
    }
    Ok(captured)
}

/// Until validation succeeds, preserve the runtime diagnostic without claiming that its supplied
/// checkpoint locator is trustworthy or that the requested snapshot has been published.
fn capture_validation_failure(
    error: MicrosandboxError,
    recovery_error: Option<&str>,
) -> MicrosandboxError {
    match recovery_error {
        Some(detail) => MicrosandboxError::SnapshotIntegrity(format!(
            "{error}; source recovery also failed: {detail}"
        )),
        None => error,
    }
}

/// Only a successful publication may supply an artifact locator. Failure reporting never rolls
/// back the runtime checkpoint or a committed destination, and never attempts another source thaw.
fn finish_capture<T>(
    published: MicrosandboxResult<T>,
    source_recovery: Option<SnapshotSourceRecoveryError>,
    artifact: impl FnOnce(&T) -> PublishedSnapshotArtifact,
) -> MicrosandboxResult<T> {
    let Some(mut failure) = source_recovery else {
        return published;
    };
    match published {
        Ok(value) => failure.artifact = Some(artifact(&value)),
        Err(error) => failure.publication_error = Some(error.to_string()),
    }
    Err(MicrosandboxError::SnapshotSourceRecovery(Box::new(failure)))
}

fn installed_artifact(snapshot: &Snapshot) -> PublishedSnapshotArtifact {
    PublishedSnapshotArtifact {
        kind: SnapshotArtifactKind::Installed,
        path: snapshot.path().to_path_buf(),
        snapshot_id: snapshot.id().to_string(),
        digest: snapshot.digest().to_string(),
        head_update: snapshot.head_update.clone(),
    }
}

fn capture_publication_failure(
    error: MicrosandboxError,
    source_recovery: Option<SnapshotSourceRecoveryError>,
) -> MicrosandboxError {
    match source_recovery {
        Some(mut failure) => {
            failure.publication_error = Some(error.to_string());
            MicrosandboxError::SnapshotSourceRecovery(Box::new(failure))
        }
        None => error,
    }
}

/// Build the artifact contents (upper copy, integrity, descriptor) into
/// owned staging. The caller promotes or discards the directory.
async fn build_artifact(
    staging: &Arc<SnapshotStaging>,
    disk: &Arc<SnapshotDiskClosure>,
    labels: &BTreeMap<String, String>,
    record_integrity: bool,
    metadata: FileSnapshotMetadata<'_>,
) -> MicrosandboxResult<(String, Manifest)> {
    let dir = staging.path();
    let FileSnapshotMetadata {
        image_reference,
        manifest_digest: manifest_digest_str,
        source_sandbox,
        root_disk,
        user,
        external_mounts,
    } = metadata;
    let total_started = Instant::now();
    let snapshot_id = SnapshotId::new(format!("snap_{:032x}", rand::random::<u128>()))
        .map_err(|e| MicrosandboxError::SnapshotIntegrity(e.to_string()))?;
    let layers_dir = dir.join(microsandbox_image::snapshot::LAYERS_DIRECTORY);
    // Create this small directory before yielding; a detached mkdir must not outlive its owner.
    std::fs::create_dir_all(&layers_dir)?;

    let copy_started = Instant::now();
    let mut captured: Vec<(DiskLayerId, SnapshotFormat, PathBuf)> =
        Vec::with_capacity(disk.sources.len());
    for source in &disk.sources {
        let layer_id = source.artifact_layer_id()?;
        let destination = dir.join(layer_path(&layer_id, source.format));
        let source_path = source.path.clone();
        let destination_for_copy = destination.clone();
        let worker_staging = staging.clone();
        let worker_disk = disk.clone();
        tokio::task::spawn_blocking(move || {
            let (_staging, _disk) = (worker_staging, worker_disk);
            copy_private_payload(&source_path, &destination_for_copy)
        })
        .await
        .map_err(|error| MicrosandboxError::Custom(format!("snapshot copy task: {error}")))??;
        if let Some((_, _, predecessor)) = captured.last() {
            microsandbox_image::checkpoint::relocate_qcow2_backing(&destination, predecessor)?;
        }
        captured.push((layer_id, source.format, destination));
    }
    let copy_us = copy_started.elapsed().as_micros();
    if disk.capture_root.is_some() {
        copy_owned_artifact_payloads(staging, disk).await?;
    }

    let payload_sync_started = Instant::now();
    for (_, _, destination) in &captured {
        let destination = destination.clone();
        tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(destination)?
                .sync_all()
        })
        .await
        .map_err(|error| MicrosandboxError::Custom(format!("snapshot fsync task: {error}")))??;
    }
    let payload_sync_us = payload_sync_started.elapsed().as_micros();

    let integrity_started = Instant::now();
    let mut integrities = Vec::with_capacity(captured.len());
    for (_, _, destination) in &captured {
        integrities.push(if record_integrity {
            Some(super::verify::compute_merkle_integrity(destination).await?)
        } else {
            None
        });
    }
    let integrity_us = integrity_started.elapsed().as_micros();

    // Labels are local presentation metadata. Persist them before the
    // descriptor is published so they never alter snapshot identity.
    let descriptor_started = Instant::now();
    super::metadata::write(dir, labels).await?;
    let mut manifest = new_file_manifest_with_id(
        snapshot_id,
        disk,
        captured
            .iter()
            .zip(integrities)
            .map(|((layer_id, format, _), integrity)| (layer_id.clone(), *format, integrity))
            .collect(),
        image_reference,
        manifest_digest_str,
        source_sandbox,
        root_disk,
    )?;
    manifest.set_restore_defaults(microsandbox_image::snapshot::RestoreDefaults { user })?;
    manifest.set_external_mounts(external_mounts)?;
    let canonical = manifest
        .to_canonical_bytes()
        .map_err(|e| MicrosandboxError::Custom(format!("manifest serialize: {e}")))?;
    let digest = manifest
        .digest()
        .map_err(|e| MicrosandboxError::Custom(format!("manifest digest: {e}")))?;

    // Atomic descriptor write: stage as `.tmp`, fsync, rename.
    let manifest_path = dir.join(DESCRIPTOR_FILENAME);
    let tmp_path = dir.join(format!("{DESCRIPTOR_FILENAME}.tmp"));
    tokio::fs::write(&tmp_path, &canonical).await?;
    let tmp_path_for_sync = tmp_path.clone();
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&tmp_path_for_sync)?;
        f.sync_all()?;
        Ok(())
    })
    .await
    .map_err(|e| MicrosandboxError::Custom(format!("snapshot fsync task: {e}")))??;
    tokio::fs::rename(&tmp_path, &manifest_path).await?;
    let descriptor_us = descriptor_started.elapsed().as_micros();
    tracing::info!(
        target: "microsandbox_checkpoint_timing",
        operation = "snapshot_build_file_artifact",
        source_sandbox,
        record_integrity,
        logical_bytes = disk.virtual_size,
        layer_count = disk.sources.len(),
        total_us = total_started.elapsed().as_micros(),
        copy_us,
        payload_sync_us,
        integrity_us,
        descriptor_us,
        "disk snapshot artifact build timing"
    );

    Ok((digest, manifest))
}

/// Keep both ends of a queued copy alive until its blocking worker has stopped.
async fn copy_owned_artifact_payloads(
    staging: &Arc<SnapshotStaging>,
    disk: &Arc<SnapshotDiskClosure>,
) -> MicrosandboxResult<()> {
    let staging = staging.clone();
    let disk = disk.clone();
    tokio::task::spawn_blocking(move || {
        let source = disk
            .capture_root
            .as_deref()
            .expect("capture root checked by caller");
        copy_owned_payloads(source, staging.path(), &disk.owned_volumes, disk.copy_files)
    })
    .await
    .map_err(|error| MicrosandboxError::Custom(format!("owned payload copy task: {error}")))?
}

fn new_file_manifest(
    disk: &SnapshotDiskClosure,
    integrities: Vec<Option<microsandbox_image::snapshot::UpperIntegrity>>,
    image_reference: String,
    manifest_digest: String,
    source_sandbox: &str,
    root_disk: SnapshotRootDisk,
) -> MicrosandboxResult<Manifest> {
    let snapshot_id = SnapshotId::new(format!("snap_{:032x}", rand::random::<u128>()))
        .map_err(|error| MicrosandboxError::SnapshotIntegrity(error.to_string()))?;
    let layers = disk
        .sources
        .iter()
        .zip(integrities)
        .map(|(source, integrity)| {
            source
                .artifact_layer_id()
                .map(|layer_id| (layer_id, source.format, integrity))
        })
        .collect::<MicrosandboxResult<Vec<_>>>()?;
    new_file_manifest_with_id(
        snapshot_id,
        disk,
        layers,
        image_reference,
        manifest_digest,
        source_sandbox,
        root_disk,
    )
}

fn new_file_manifest_with_id(
    snapshot_id: SnapshotId,
    disk: &SnapshotDiskClosure,
    layer_inputs: Vec<(
        DiskLayerId,
        SnapshotFormat,
        Option<microsandbox_image::snapshot::UpperIntegrity>,
    )>,
    image_reference: String,
    manifest_digest: String,
    source_sandbox: &str,
    root_disk: SnapshotRootDisk,
) -> MicrosandboxResult<Manifest> {
    if layer_inputs.is_empty() || layer_inputs.len() != disk.sources.len() {
        return Err(MicrosandboxError::SnapshotIntegrity(
            "snapshot disk closure and integrity inputs differ".into(),
        ));
    }
    let head = layer_inputs
        .last()
        .expect("checked non-empty layer inputs")
        .0
        .clone();
    let disk_format = layer_inputs
        .last()
        .expect("checked non-empty layer inputs")
        .1;
    let capacities = microsandbox_image::checkpoint::layer_capacities(
        disk.sources
            .iter()
            .map(|source| microsandbox_image::checkpoint::CompactLayer {
                path: source.path.clone(),
                qcow2: source.format == SnapshotFormat::Qcow2,
            })
            .collect(),
    )?;
    let mut predecessor = None;
    let layers = layer_inputs
        .into_iter()
        .zip(capacities)
        .map(|((layer_id, format, integrity), virtual_size)| {
            let backing = predecessor.replace(layer_id.clone());
            DiskLayer {
                layer_id,
                format,
                virtual_size,
                backing,
                payload: LayerPayload {
                    file_kind: LayerFileKind::Regular,
                    integrity,
                },
            }
        })
        .collect();
    let mut manifest = Manifest {
        schema: SCHEMA.into(),
        snapshot_id,
        scope: SnapshotScope::Disk,
        state: SnapshotState::File(FileSnapshotState {
            disk_format,
            filesystem: "ext4".into(),
            virtual_size: disk.virtual_size,
            head,
            layers,
        }),
        capture: SnapshotCapture {
            created_at: Utc::now().to_rfc3339(),
            source_lineage: Some(source_sandbox.to_string()),
            source_checkpoint: None,
            // Stopped or crashed captures carry no guest-sync proof. Owned inventory alone
            // must not upgrade the conservative classification of disk-only snapshots.
            consistency: SnapshotConsistency::CrashConsistent,
        },
        image: ImageRef {
            reference: image_reference,
            manifest_digest,
        },
        root_disk,
        parent: None,
        requires: Vec::new(),
        extensions: BTreeMap::new(),
    };
    // Both installed and archive-only disk captures use this manifest. Only the
    // configuration tied to this disk cut can establish the source clock policy.
    if let Some(clock) = disk
        .configuration
        .as_ref()
        .and_then(|capture| capture.configuration().spec.runtime.guest_clock)
    {
        manifest.set_guest_clock(clock)?;
    }
    manifest.set_owned_volumes(disk.owned_volumes.clone())?;
    manifest
        .validate()
        .map_err(|error| MicrosandboxError::SnapshotIntegrity(error.to_string()))?;
    Ok(manifest)
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

/// Guest paths of the host-backed mounts the captured disk was written under.
///
/// The configuration the runtime recorded with the disk cut comes first. A runtime that
/// records none leaves the catalog: the active configuration while the sandbox is live, so
/// a mount staged for the next start stays out of the snapshot, and the saved configuration
/// once it has stopped, whatever active configuration its last run left behind.
fn captured_external_mounts(
    current: &sandbox_entity::Model,
    captured: Option<&SandboxConfig>,
) -> MicrosandboxResult<Vec<String>> {
    if let Some(captured) = captured {
        return uncaptured_mount_paths(&captured.spec.mounts);
    }

    let live = matches!(
        current.status,
        SandboxStatus::Running | SandboxStatus::Paused
    );
    let config_json = if live {
        current.active_config.as_deref().unwrap_or(&current.config)
    } else {
        &current.config
    };
    let config: SandboxConfig = serde_json::from_str(config_json)?;

    uncaptured_mount_paths(&config.spec.mounts)
}

/// Guest paths of mounts backed by host state that a disk snapshot never captures.
fn uncaptured_mount_paths(mounts: &[VolumeMount]) -> MicrosandboxResult<Vec<String>> {
    let mut guest_paths = Vec::new();
    for mount in mounts {
        let is_host_backed = matches!(
            mount,
            VolumeMount::Bind { .. } | VolumeMount::Named { .. } | VolumeMount::DiskImage { .. }
        );
        if !is_host_backed {
            continue;
        }

        // Older versions saved guest paths as typed (`/data/`); restore compares canonical ones.
        let mut mount = mount.clone();
        canonicalize_volume_mounts(std::slice::from_mut(&mut mount))?;

        guest_paths.push(mount.guest().to_string());
    }

    Ok(guest_paths)
}

/// Resolve the root layout carried by a snapshot while retaining the ownership boundary for
/// caller-provided disk images.
fn snapshot_root_disk(
    root_disk: Option<&RootDisk>,
    source_sandbox: &str,
) -> MicrosandboxResult<SnapshotRootDisk> {
    match root_disk {
        Some(RootDisk::Tmpfs { size_mib }) => Ok(SnapshotRootDisk::Tmpfs {
            size_mib: *size_mib,
        }),
        Some(RootDisk::DiskImage { .. }) => Err(MicrosandboxError::InvalidConfig(format!(
            "sandbox '{source_sandbox}' uses a user-owned disk-image root disk, which microsandbox does not snapshot"
        ))),
        Some(RootDisk::Flat { .. }) => Ok(SnapshotRootDisk::Flat),
        Some(RootDisk::Managed { .. }) | None => Ok(SnapshotRootDisk::Managed),
    }
}

/// Resident runtimes return a sealed closure while retaining their lifecycle lock.
/// Stopped callers own that lock themselves. Packaging never reads a live writable head.
#[allow(clippy::too_many_arguments)]
async fn capture_disk_source(
    local: &LocalContext,
    sandbox_dir: &Path,
    source: &str,
    source_id: i32,
    status: SandboxStatus,
    root_disk: &SnapshotRootDisk,
    mounts: &[microsandbox_types::VolumeMount],
    lifecycle_guard: Option<Arc<microsandbox_runtime::ipc::SandboxLifecycleGuard>>,
    guest_flush: microsandbox_types::GuestFlush,
) -> MicrosandboxResult<SnapshotDiskClosure> {
    if !matches!(status, SandboxStatus::Running | SandboxStatus::Paused) {
        if guest_flush == microsandbox_types::GuestFlush::Required {
            return Err(MicrosandboxError::InvalidConfig(
                "required guest flush is unavailable for a stopped or crashed source; use auto or skip to capture its existing disk state".into(),
            ));
        }
        let lifecycle_guard = lifecycle_guard.ok_or_else(|| {
            MicrosandboxError::Runtime("stopped disk capture requires lifecycle ownership".into())
        })?;
        let model = sandbox_entity::Entity::find_by_id(source_id)
            .one(local.db().await?.read())
            .await?
            .ok_or_else(|| MicrosandboxError::SandboxNotFound(source.into()))?;
        let config =
            SandboxConfig::from_stored(&model.config, model.caller_config_overrides.as_deref())?;
        let db = local.db().await?.write().clone();
        let jailed_history =
            crate::runtime::protected_state::verify_existing_jail_quiescence(local, source).await?;
        #[cfg(target_os = "linux")]
        let host_receipt = crate::runtime::protected_state::has_jail_history(local, source).await?;
        #[cfg(not(target_os = "linux"))]
        let host_receipt = false;
        if host_receipt && crate::supervisor::jailed_effect_identity().is_none() {
            return Err(MicrosandboxError::InvalidConfig(
                "jailed stopped capture requires the supervisor".into(),
            ));
        }
        let storage = crate::context::local::creation::CreationStorage::acquire(local, source)?;
        crate::runtime::protected_state::prepare_with_verified_jail_quiescence(
            local,
            &config,
            &storage,
            jailed_history,
        )
        .await?;
        let sandbox_dir = sandbox_dir.to_path_buf();
        let root_disk = root_disk.clone();
        let mounts = mounts.to_vec();
        return tokio::task::spawn_blocking(move || {
            // These synchronous helpers own a current-thread runtime. Run the whole cut away
            // from Tokio's async executor, and retain ownership even if its await is canceled.
            let _lifecycle_guard = lifecycle_guard;
            let _storage = storage;
            let observer = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let selected = if host_receipt {
                None
            } else {
                Some(observer.block_on(StoppedConfigurationCapture::prepare(
                    db,
                    sandbox_dir.clone(),
                    source_id,
                    Arc::clone(&_lifecycle_guard),
                ))?)
            };
            let configuration = selected
                .as_ref()
                .map(|s| s.configuration())
                .transpose()?
                .flatten();
            let mounts = configuration
                .as_ref()
                .map(|config| config.spec.mounts.as_slice())
                .unwrap_or(&mounts);
            let mut disk = snapshot_disk_closure(&sandbox_dir, &root_disk)?;
            disk.copy_files = _storage.copy_snapshot_files;
            if mounts
                .iter()
                .any(|mount| matches!(mount, microsandbox_types::VolumeMount::Owned { .. }))
            {
                // Staging belongs to the worker until its complete closure is returned. An
                // error or a canceled caller drops it only after all capture work has stopped.
                let staging = private_staging(&sandbox_dir, ".owned-disk-snapshot-", "")?;
                disk.owned_volumes =
                    capture_stopped_owned_volumes(&sandbox_dir, staging.path(), mounts)?;
                disk.capture_root = Some(staging.keep());
            }
            disk.configuration = match selected {
                Some(selection) => observer.block_on(selection.finish())?,
                None => None,
            };
            disk._stopped_guard = Some(_lifecycle_guard);
            Ok(disk)
        })
        .await
        .map_err(|error| {
            MicrosandboxError::Runtime(format!("stopped disk capture task: {error}"))
        })?;
    }
    crate::runtime::protected_state::require_running(local, source)?;
    let id = format!("disk_{:032x}", rand::random::<u128>());
    let session = local.require_control_session(source).await?;
    let configuration = ExpectedConfigurationCapture::prepare(local, source, &session).await?;
    let captured = session
        .create_disk_checkpoint(id.clone(), guest_flush, configuration.is_some())
        .await?;
    let expected_path = sandbox_dir.join("checkpoints").join(&id);
    let expected_device = match root_disk {
        SnapshotRootDisk::Flat => "vda",
        SnapshotRootDisk::Managed => "vdb",
        SnapshotRootDisk::Tmpfs { .. } => {
            return Err(MicrosandboxError::InvalidConfig(
                "tmpfs requires a full snapshot".into(),
            ));
        }
    };
    let configuration_root =
        microsandbox_runtime::retention::disk_configuration_root(&captured.disk)?;
    let receipt = captured.configuration.clone();
    let mut disk =
        validate_live_disk_capture(captured, &id, expected_path, expected_device, mounts)?;
    disk.configuration = configuration
        .map(|expected| expected.read(&id, &configuration_root, receipt.as_ref()))
        .transpose()?
        .flatten();
    if let Some(configuration) = &disk.configuration {
        validate_owned_inventory(
            &configuration.configuration().spec.mounts,
            &disk.owned_volumes,
        )?;
    }
    disk.copy_files = local.config().copy_snapshot_files();
    // A live runtime owns the lifecycle lock, not this SDK call. If the source was replaced
    // between lookup and capture, never publish its disk under the original image/config.
    let current = sandbox_entity::Entity::find()
        .filter(sandbox_entity::Column::Name.eq(source))
        .one(local.db().await?.read())
        .await?;
    if current.is_none_or(|model| model.id != source_id) {
        return Err(MicrosandboxError::Runtime(
            "snapshot source was replaced during disk capture; retry with the current sandbox"
                .into(),
        ));
    }
    Ok(disk)
}

/// Adopt only the closure bound to this operation before validating its fallible contents.
fn validate_live_disk_capture(
    captured: microsandbox_runtime::control::DiskCheckpointControlState,
    id: &str,
    expected_path: PathBuf,
    expected_device: &str,
    mounts: &[microsandbox_types::VolumeMount],
) -> MicrosandboxResult<SnapshotDiskClosure> {
    if captured.checkpoint_id != id
        || captured.path != expected_path
        || captured.disk.device_id != expected_device
    {
        return Err(MicrosandboxError::SnapshotIntegrity(
            "disk capture identity, path, or root device mismatch".into(),
        ));
    }
    // Once the runtime response identifies our sealed generation, every later failure must
    // reclaim it. Never adopt a returned locator that failed the operation identity checks.
    let mut capture = SnapshotDiskClosure {
        _stopped_guard: None,
        copy_files: false,
        configuration: None,
        sources: Vec::new(),
        virtual_size: 0,
        capture_root: Some(expected_path),
        owned_volumes: captured.owned_volumes,
    };
    captured
        .disk
        .validate()
        .map_err(|e| MicrosandboxError::SnapshotIntegrity(e.to_string()))?;
    validate_owned_inventory(mounts, &capture.owned_volumes)?;
    let sources = captured
        .disk
        .layers
        .iter()
        .map(|layer| {
            let format = match layer.format.as_str() {
                "raw" => SnapshotFormat::Raw,
                "qcow2" => SnapshotFormat::Qcow2,
                other => {
                    return Err(MicrosandboxError::SnapshotIntegrity(format!(
                        "unsupported live disk format {other}"
                    )));
                }
            };
            Ok(SnapshotDiskSource {
                path: captured
                    .path
                    .join("layers")
                    .join(format!("{}.{}", layer.layer_id, layer.format)),
                format,
                sealed_layer_id: Some(
                    DiskLayerId::new(layer.layer_id.clone())
                        .map_err(|error| MicrosandboxError::SnapshotIntegrity(error.to_string()))?,
                ),
            })
        })
        .collect::<MicrosandboxResult<Vec<_>>>()?;
    let size = captured
        .disk
        .layers
        .last()
        .ok_or_else(|| MicrosandboxError::SnapshotIntegrity("empty disk capture".into()))?
        .virtual_size;
    let mut disk = validate_snapshot_disk_sources(sources, size)?;
    disk.capture_root = capture.capture_root.take();
    disk.owned_volumes = std::mem::take(&mut capture.owned_volumes);
    Ok(disk)
}

pub(crate) fn validate_owned_inventory(
    mounts: &[microsandbox_types::VolumeMount],
    volumes: &[microsandbox_image::snapshot::OwnedVolumeCapture],
) -> MicrosandboxResult<()> {
    use microsandbox_image::snapshot::OwnedMountSnapshot;
    let expected = mounts
        .iter()
        .filter(|mount| matches!(mount, microsandbox_types::VolumeMount::Owned { .. }))
        .map(|mount| {
            Ok((
                microsandbox_types::owned_volume_mount_id(mount.guest()),
                OwnedMountSnapshot::from_mount(mount)?,
            ))
        })
        .collect::<MicrosandboxResult<BTreeMap<_, _>>>()?;
    microsandbox_image::snapshot::validate_owned_volumes(volumes)?;
    let actual = volumes
        .iter()
        .map(|volume| (volume.mount_id.clone(), volume.mount.clone()))
        .collect::<BTreeMap<_, _>>();
    if actual != expected {
        return Err(MicrosandboxError::SnapshotIntegrity(
            "runtime capture omits or changes required owned storage; use a matching runtime"
                .into(),
        ));
    }
    Ok(())
}

/// The portable descriptor and execution closure must require exactly the same owned backing.
pub(crate) fn validate_checkpoint_owned_inventory(
    manifest: &Manifest,
    checkpoint: &microsandbox_image::checkpoint::CheckpointManifest,
) -> MicrosandboxResult<()> {
    if manifest.owned_volumes()? != checkpoint.owned_volumes {
        return Err(MicrosandboxError::SnapshotIntegrity(
            "snapshot descriptor and checkpoint owned storage inventories disagree".into(),
        ));
    }
    Ok(())
}

fn capture_stopped_owned_volumes(
    sandbox: &Path,
    destination: &Path,
    mounts: &[microsandbox_types::VolumeMount],
) -> MicrosandboxResult<Vec<microsandbox_image::snapshot::OwnedVolumeCapture>> {
    use microsandbox_image::snapshot::{
        OwnedDirectoryPayload, OwnedMountSnapshot, OwnedVolumeCapture, OwnedVolumeData,
    };
    use microsandbox_types::{OwnedVolumeStorage, VolumeMount};
    let mut volumes = Vec::new();
    for mount in mounts {
        let VolumeMount::Owned {
            storage, options, ..
        } = mount
        else {
            continue;
        };
        let mount_id = microsandbox_types::owned_volume_mount_id(mount.guest());
        let parent = sandbox.join("owned-volumes").join(&mount_id);
        for path in [sandbox.join("owned-volumes"), parent.clone()] {
            if !std::fs::symlink_metadata(path)?.file_type().is_dir() {
                return Err(MicrosandboxError::SnapshotIntegrity(
                    "owned backing parent is missing or not a directory".into(),
                ));
            }
        }
        let data = match storage {
            OwnedVolumeStorage::Directory { .. } => {
                std::fs::create_dir_all(destination.join("owned"))?;
                let snapshot = microsandbox_filesystem::OwnedDirectorySnapshot::capture(
                    &parent.join("data"),
                    &destination.join("owned").join(&mount_id),
                )?;
                OwnedVolumeData::Directory {
                    descriptor: OwnedDirectoryPayload {
                        digest: snapshot.digest()?,
                        bytes: snapshot.descriptor_bytes()?.len() as u64,
                    },
                    files: snapshot
                        .payloads()
                        .into_iter()
                        .map(|payload| OwnedDirectoryPayload {
                            digest: payload.digest,
                            bytes: payload.bytes,
                        })
                        .collect(),
                }
            }
            OwnedVolumeStorage::Disk { capacity_mib } => {
                let virtual_size = u64::from(*capacity_mib) * 1024 * 1024;
                // The nominal raw file is only the initial generation. After a checkpoint
                // or compaction the runtime journal owns the complete backing chain.
                let generation = microsandbox_runtime::checkpoint::capture_stopped_owned_disk(
                    &sandbox.join("runtime"),
                    &mount_id,
                    &parent.join("disk.raw"),
                    options.readonly,
                    destination,
                )
                .map_err(MicrosandboxError::SnapshotIntegrity)?;
                if virtual_size == 0
                    || generation.layers.last().map(|layer| layer.virtual_size)
                        != Some(virtual_size)
                {
                    return Err(MicrosandboxError::SnapshotIntegrity(
                        "owned disk differs from its configured capacity".into(),
                    ));
                }
                OwnedVolumeData::Disk { generation }
            }
        };
        volumes.push(OwnedVolumeCapture {
            mount_id,
            mount: OwnedMountSnapshot::from_mount(mount)?,
            data,
        });
    }
    validate_owned_inventory(mounts, &volumes)?;
    Ok(volumes)
}

/// Copy required owned payloads into an unpublished artifact and verify the copies.
fn copy_owned_payloads(
    source: &Path,
    destination: &Path,
    volumes: &[microsandbox_image::snapshot::OwnedVolumeCapture],
    copy_files: bool,
) -> MicrosandboxResult<()> {
    use microsandbox_image::snapshot::OwnedVolumeData;
    for volume in volumes {
        let paths = match &volume.data {
            OwnedVolumeData::Directory { .. } => {
                // Even an empty namespace has a complete payload container.
                std::fs::create_dir_all(destination.join(volume.directory_path()).join("files"))?;
                volume
                    .directory_payloads()
                    .into_iter()
                    .map(|(path, _)| path)
                    .collect::<Vec<_>>()
            }
            OwnedVolumeData::Disk { generation } => generation
                .layers
                .iter()
                .map(|layer| {
                    Path::new("layers").join(format!("{}.{}", layer.layer_id, layer.format))
                })
                .collect(),
        };
        for path in paths {
            let target = destination.join(&path);
            std::fs::create_dir_all(target.parent().expect("owned payload has a parent"))?;
            copy_checkpoint_file(&source.join(path), &target, copy_files)?;
        }
    }
    microsandbox_image::snapshot::verify_owned_directory_payloads(destination, volumes)?;
    for volume in volumes {
        if let OwnedVolumeData::Disk { generation } = &volume.data {
            for layer in &generation.layers {
                let target = destination
                    .join("layers")
                    .join(format!("{}.{}", layer.layer_id, layer.format));
                if std::fs::metadata(&target)?.len() != layer.file_size {
                    return Err(MicrosandboxError::SnapshotIntegrity(
                        "copied owned disk length differs".into(),
                    ));
                }
                if let Some(expected) = &layer.integrity_root
                    && microsandbox_image::checkpoint::sparse_file_integrity(&target)?.root
                        != *expected
                {
                    return Err(MicrosandboxError::SnapshotIntegrity(
                        "copied owned disk integrity differs".into(),
                    ));
                }
            }
        }
    }
    Ok(())
}

fn snapshot_disk_closure(
    sandbox_dir: &Path,
    root_disk: &SnapshotRootDisk,
) -> MicrosandboxResult<SnapshotDiskClosure> {
    let expected_device = match root_disk {
        SnapshotRootDisk::Managed => "vdb",
        SnapshotRootDisk::Flat => "vda",
        SnapshotRootDisk::Tmpfs { .. } => {
            return Err(MicrosandboxError::SnapshotIntegrity(
                "tmpfs root has no stopped disk closure".into(),
            ));
        }
    };
    if let Some(chain) = microsandbox_runtime::checkpoint::load_runtime_owned_root_chain(
        &sandbox_dir.join("runtime"),
    )
    .map_err(MicrosandboxError::Runtime)?
    {
        if chain.device_id != expected_device {
            return Err(MicrosandboxError::SnapshotIntegrity(format!(
                "root-disk journal names {} but the snapshot layout requires {expected_device}",
                chain.device_id
            )));
        }
        let sources = chain
            .layers
            .into_iter()
            .map(|layer| {
                let format = match layer.format.as_str() {
                    "raw" => SnapshotFormat::Raw,
                    "qcow2" => SnapshotFormat::Qcow2,
                    other => {
                        return Err(MicrosandboxError::SnapshotIntegrity(format!(
                            "root-disk journal uses unsupported format {other:?}"
                        )));
                    }
                };
                Ok(SnapshotDiskSource {
                    path: layer.path,
                    format,
                    sealed_layer_id: None,
                })
            })
            .collect::<MicrosandboxResult<Vec<_>>>()?;
        return validate_snapshot_disk_sources(sources, chain.virtual_size);
    }

    let path = sandbox_dir.join(match root_disk {
        SnapshotRootDisk::Managed => "upper.ext4",
        SnapshotRootDisk::Flat => crate::sandbox::flat_rootfs::FLAT_ROOTFS_FILENAME,
        SnapshotRootDisk::Tmpfs { .. } => unreachable!("rejected above"),
    });
    let virtual_size = std::fs::symlink_metadata(&path)
        .map_err(|error| {
            MicrosandboxError::SnapshotIntegrity(format!(
                "cannot read snapshot root disk {}: {error}",
                path.display()
            ))
        })?
        .len();
    validate_snapshot_disk_sources(
        vec![SnapshotDiskSource {
            path,
            format: SnapshotFormat::Raw,
            sealed_layer_id: None,
        }],
        virtual_size,
    )
}

fn validate_snapshot_disk_sources(
    sources: Vec<SnapshotDiskSource>,
    virtual_size: u64,
) -> MicrosandboxResult<SnapshotDiskClosure> {
    if sources.is_empty() || virtual_size == 0 {
        return Err(MicrosandboxError::SnapshotIntegrity(
            "snapshot root-disk closure is empty or has zero capacity".into(),
        ));
    }
    for source in &sources {
        let metadata = std::fs::symlink_metadata(&source.path).map_err(|error| {
            MicrosandboxError::SnapshotIntegrity(format!(
                "cannot read snapshot layer {}: {error}",
                source.path.display()
            ))
        })?;
        if !metadata.file_type().is_file() {
            return Err(MicrosandboxError::SnapshotIntegrity(format!(
                "snapshot layer is not a regular file: {}",
                source.path.display()
            )));
        }
    }
    Ok(SnapshotDiskClosure {
        _stopped_guard: None,
        copy_files: false,
        configuration: None,
        sources,
        virtual_size,
        capture_root: None,
        owned_volumes: Vec::new(),
    })
}

fn oci_reference_string(config: &SandboxConfig) -> MicrosandboxResult<String> {
    use crate::sandbox::RootfsSource;
    match &config.spec.image {
        RootfsSource::Oci(oci) => Ok(oci.reference.clone()),
        _ => Err(MicrosandboxError::InvalidConfig(
            "snapshot requires an OCI-rooted sandbox".into(),
        )),
    }
}

fn resolve_destination(
    local: &LocalContext,
    name: &str,
    dest_dir: Option<PathBuf>,
) -> MicrosandboxResult<PathBuf> {
    validate_snapshot_name(name)?;
    Ok(dest_dir.unwrap_or_else(|| local.snapshots_dir()).join(name))
}

fn validate_snapshot_name(name: &str) -> MicrosandboxResult<()> {
    if name.is_empty() {
        return Err(MicrosandboxError::InvalidConfig(
            "snapshot name must not be empty".into(),
        ));
    }
    if name.len() > 255 {
        return Err(MicrosandboxError::InvalidConfig(
            "snapshot name must not exceed 255 bytes".into(),
        ));
    }
    // Reject names the open/get/remove resolvers would misread: leading '.'
    // and '~' or a '/' read as paths, and ':' collides with digest prefixes
    // (sha256:...). Such a snapshot would be creatable but unaddressable.
    if name.contains('/')
        || name.contains('\\')
        || name.contains(':')
        || name.starts_with('.')
        || name.starts_with('~')
    {
        return Err(MicrosandboxError::InvalidConfig(format!(
            "snapshot name must be a bare identifier, not a path: '{name}' (use dest_dir to choose a parent directory)"
        )));
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CheckpointDurability {
    Durable,
    Transient,
}

/// Materialize only the members of a published checkpoint closure.
///
/// The immutable root is copied last, so an interrupted copy never looks like a published
/// checkpoint. Unless copying is requested, regular files are hard-linked on the same
/// filesystem. Copies retain sparse/reflink optimizations through `fast_copy`.
pub(crate) fn materialize_checkpoint_closure(
    source: &Path,
    destination: &Path,
    copy_files: bool,
) -> std::io::Result<()> {
    materialize_checkpoint_tree(
        source,
        destination,
        CheckpointDurability::Durable,
        copy_files,
    )
}

/// Construction-only closure: retain independent links, but do not make disposable staging
/// durable. Persistent disk successors are published separately before guest activation.
pub(crate) fn stage_checkpoint_closure(
    source: &Path,
    destination: &Path,
    copy_files: bool,
) -> std::io::Result<()> {
    materialize_checkpoint_tree(
        source,
        destination,
        CheckpointDurability::Transient,
        copy_files,
    )
}

/// Retain immutable local capture files without copying RAM or publishing a snapshot.
pub(crate) fn stage_local_branch_closure(source: &Path, destination: &Path) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    if super::independent::jailed_destination() {
        return super::independent::copy_owned_closure(
            source,
            destination,
            &[
                "objects",
                "layers",
                "owned",
                "local-disk-admission.json",
                "branch.json",
            ],
            false,
        );
    }
    // Batch staging and children are on the same sandbox filesystem. Require links rather
    // than silently copying large disk layers; RAM is outside this tree and stays pinned.
    // Links are required even when snapshot files are copied: the runtime's disk receipts
    // bind these exact inodes. Child adoption makes the lasting copies.
    std::fs::create_dir_all(destination)?;
    for member in [
        "objects",
        "layers",
        "owned",
        "local-disk-admission.json",
        "branch.json",
    ] {
        let path = source.join(member);
        if member != "branch.json" && !path.try_exists()? {
            continue;
        }
        link_local_branch_member(&path, &destination.join(member))?;
    }
    Ok(())
}

fn link_local_branch_member(source: &Path, destination: &Path) -> std::io::Result<()> {
    let metadata = std::fs::symlink_metadata(source)?;
    if metadata.is_file() {
        std::fs::hard_link(source, destination)
    } else if metadata.is_dir() {
        std::fs::create_dir(destination)?;
        for entry in std::fs::read_dir(source)? {
            let entry = entry?;
            link_local_branch_member(&entry.path(), &destination.join(entry.file_name()))?;
        }
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "local branch member is not a regular file or directory",
        ))
    }
}

fn materialize_checkpoint_tree(
    source: &Path,
    destination: &Path,
    durability: CheckpointDurability,
    copy_files: bool,
) -> std::io::Result<()> {
    let source_metadata = std::fs::symlink_metadata(source)?;
    if !source_metadata.file_type().is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "checkpoint source is not a directory",
        ));
    }
    std::fs::create_dir_all(destination)?;

    for member in ["objects", "layers", "owned"] {
        let source_member = source.join(member);
        match std::fs::symlink_metadata(&source_member) {
            Ok(metadata) if metadata.file_type().is_dir() => {
                copy_checkpoint_directory(
                    &source_member,
                    &destination.join(member),
                    durability,
                    copy_files,
                )?;
            }
            Ok(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("checkpoint member {member:?} is not a directory"),
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }

    copy_checkpoint_file(
        &source.join("checkpoint.json"),
        &destination.join("checkpoint.json"),
        copy_files,
    )?;

    if durability == CheckpointDurability::Durable {
        sync_directory(destination)?;
    }

    Ok(())
}

fn copy_checkpoint_directory(
    source: &Path,
    destination: &Path,
    durability: CheckpointDurability,
    copy_files: bool,
) -> std::io::Result<()> {
    std::fs::create_dir(destination)?;

    for entry in std::fs::read_dir(source)? {
        let entry = entry?;
        let source_path = entry.path();
        let destination_path = destination.join(entry.file_name());
        let metadata = std::fs::symlink_metadata(&source_path)?;

        if metadata.file_type().is_dir() {
            copy_checkpoint_directory(&source_path, &destination_path, durability, copy_files)?;
        } else if metadata.file_type().is_file() {
            copy_checkpoint_file(&source_path, &destination_path, copy_files)?;
        } else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "checkpoint member is not a regular file or directory: {}",
                    source_path.display()
                ),
            ));
        }
    }

    if durability == CheckpointDurability::Durable {
        sync_directory(destination)?;
    }

    Ok(())
}

pub(crate) fn copy_checkpoint_file(
    source: &Path,
    destination: &Path,
    copy_files: bool,
) -> std::io::Result<()> {
    let metadata = std::fs::symlink_metadata(source)?;
    if !metadata.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "checkpoint member is not a regular file: {}",
                source.display()
            ),
        ));
    }
    if !copy_files && std::fs::hard_link(source, destination).is_ok() {
        return Ok(());
    }
    copy_private_payload(source, destination)
}

async fn write_descriptor(directory: &Path, canonical: &[u8]) -> MicrosandboxResult<()> {
    let directory = directory.to_path_buf();
    let canonical = canonical.to_vec();
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        use std::io::Write;

        let manifest_path = directory.join(DESCRIPTOR_FILENAME);
        let temporary = directory.join(format!(
            ".{DESCRIPTOR_FILENAME}.{:016x}.tmp",
            rand::random::<u64>()
        ));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        file.write_all(&canonical)?;
        file.sync_all()?;
        drop(file);
        if let Err(error) = std::fs::rename(&temporary, &manifest_path) {
            let _ = std::fs::remove_file(&temporary);
            return Err(error);
        }
        sync_directory(&directory)
    })
    .await
    .map_err(|error| MicrosandboxError::Custom(format!("snapshot descriptor task: {error}")))??;
    Ok(())
}

/// Atomically replace an installed snapshot while retaining the previous artifact until the new
/// staging directory is in place. If promotion fails, the previous destination is restored.
async fn promote_snapshot_directory(
    staging: &Arc<SnapshotStaging>,
    destination: &Path,
    force: bool,
) -> MicrosandboxResult<()> {
    let staging = staging.clone();
    let destination = destination.to_path_buf();
    if !force && tokio::fs::symlink_metadata(&destination).await.is_ok() {
        return Err(MicrosandboxError::SnapshotAlreadyExists(
            destination.display().to_string(),
        ));
    }
    let lease = super::lease::deletion(&destination)?.ok_or_else(|| {
        MicrosandboxError::Custom("snapshot is in use by an active operation".into())
    })?;
    tokio::spawn(async move {
        let _lease = lease;
        promote_snapshot_directory_inner(staging.path(), &destination, force).await
    })
    .await
    .map_err(|error| MicrosandboxError::Custom(format!("snapshot promotion task: {error}")))?
}

async fn promote_snapshot_directory_inner(
    staging: &Path,
    destination: &Path,
    force: bool,
) -> MicrosandboxResult<()> {
    let parent = destination.parent().ok_or_else(|| {
        MicrosandboxError::InvalidConfig(format!(
            "snapshot destination has no parent directory: {}",
            destination.display()
        ))
    })?;
    if staging.parent() != Some(parent) {
        return Err(MicrosandboxError::InvalidConfig(
            "snapshot staging and destination must share a parent directory".into(),
        ));
    }

    if !destination.exists() {
        tokio::fs::rename(staging, destination).await?;
        sync_directory_async(parent).await?;
        return Ok(());
    }
    if !force {
        return Err(MicrosandboxError::SnapshotAlreadyExists(
            destination.display().to_string(),
        ));
    }

    let file_name = destination
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("snapshot");
    let backup = parent.join(format!(
        ".{file_name}.{:016x}.replaced",
        rand::random::<u64>()
    ));
    tokio::fs::rename(destination, &backup).await?;
    if let Err(promote_error) = tokio::fs::rename(staging, destination).await {
        match tokio::fs::rename(&backup, destination).await {
            Ok(()) => {
                let _ = sync_directory_async(parent).await;
                return Err(promote_error.into());
            }
            Err(rollback_error) => {
                return Err(MicrosandboxError::Custom(format!(
                    "failed to publish snapshot ({promote_error}) and failed to restore the previous artifact from {} ({rollback_error})",
                    backup.display()
                )));
            }
        }
    }
    sync_directory_async(parent).await?;
    remove_path(&backup).await?;
    sync_directory_async(parent).await?;
    Ok(())
}

async fn remove_path(path: &Path) -> std::io::Result<()> {
    let metadata = tokio::fs::symlink_metadata(path).await?;
    if metadata.file_type().is_dir() {
        tokio::fs::remove_dir_all(path).await
    } else {
        tokio::fs::remove_file(path).await
    }
}

async fn sync_directory_async(path: &Path) -> std::io::Result<()> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || sync_directory(&path))
        .await
        .map_err(std::io::Error::other)?
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> std::io::Result<()> {
    std::fs::File::open(path)?.sync_all()
}

#[cfg(windows)]
fn sync_directory(_path: &Path) -> std::io::Result<()> {
    // Directory handles require platform-specific flags and directory renames already provide the
    // atomic visibility guarantee used here. File payloads and descriptors are still flushed.
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use microsandbox_types::DiskImageFormat;
    use sea_orm::{
        ActiveModelTrait, ActiveValue::Set, ConnectionTrait, DatabaseBackend, Statement,
    };

    use super::*;
    use crate::{
        context::local::creation::CreationStorage,
        sandbox::{RootfsSource, SandboxBuilder},
    };

    const CAPTURE_BASE_ID: &str = "layer_00000000000000000000000000000001";

    #[tokio::test]
    async fn incomplete_creation_cannot_publish_disk_snapshots() {
        for archive in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let local = crate::test_support::local_backend_builder(temp.path().join("home"))
                .build()
                .unwrap();
            let mut config = SandboxConfig::default();
            config.spec.name = "unfinished".into();
            config.spec.image = RootfsSource::oci("alpine:3.21");
            config.manifest_digest = Some(format!("sha256:{}", "1".repeat(64)));
            let db = local.db().await.unwrap();
            db.write().execute_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "INSERT INTO sandbox (name, config, status, ephemeral, creation_state) VALUES ('unfinished', ?, 'Starting', 0, 'preparing')",
                [serde_json::to_string(&config).unwrap().into()],
            )).await.unwrap();
            let source = local.sandboxes_dir().join("unfinished");
            std::fs::create_dir_all(&source).unwrap();
            std::fs::write(source.join("upper.ext4"), b"partially copied disk").unwrap();
            let request = SnapshotConfig {
                name: "captured".into(),
                source_sandbox: "unfinished".into(),
                group: None,
                dest_dir: None,
                labels: Vec::new(),
                force: false,
                record_integrity: false,
                full: false,
                guest_flush: Default::default(),
            };
            let out = temp.path().join("captured.msnap");

            let result = if archive {
                create_snapshot_archive(&local, request, &out, false)
                    .await
                    .map(|_| ())
            } else {
                create_snapshot(&local, request).await.map(|_| ())
            };

            let error = result.expect_err("an incomplete disk must never become a snapshot");
            assert!(error.to_string().contains("incomplete creation"), "{error}");
            assert!(!out.exists());
            assert!(
                super::super::store::list_indexed(&local)
                    .await
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[test]
    fn batch_staging_retains_owned_payloads_after_the_first_child_is_removed() {
        let source = tempfile::tempdir().unwrap();
        let batch = tempfile::tempdir().unwrap();
        let sibling = tempfile::tempdir().unwrap();
        let payload = "owned/mount-test/payloads/data";
        std::fs::create_dir_all(source.path().join("owned/mount-test/payloads")).unwrap();
        std::fs::write(source.path().join(payload), b"captured owned data").unwrap();
        std::fs::write(source.path().join("branch.json"), b"{}").unwrap();
        stage_local_branch_closure(source.path(), batch.path()).unwrap();
        source.close().unwrap();
        stage_local_branch_closure(batch.path(), sibling.path()).unwrap();
        batch.close().unwrap();
        assert_eq!(
            std::fs::read(sibling.path().join(payload)).unwrap(),
            b"captured owned data"
        );
    }

    async fn fixture_source(local: &LocalContext) {
        let mut config = SandboxConfig::default();
        config.spec.name = "box".into();
        std::fs::create_dir_all(local.sandboxes_dir().join("box")).unwrap();
        sandbox_entity::ActiveModel {
            name: Set("box".into()),
            config: Set(serde_json::to_string(&config).unwrap()),
            status: Set(SandboxStatus::Crashed),
            ephemeral: Set(false),
            ..Default::default()
        }
        .insert(local.db().await.unwrap().write())
        .await
        .unwrap();
    }

    fn file_metadata(root_disk: SnapshotRootDisk) -> FileSnapshotMetadata<'static> {
        FileSnapshotMetadata {
            image_reference: "docker.io/library/alpine:3.20".into(),
            manifest_digest: format!("sha256:{}", "a".repeat(64)),
            source_sandbox: "box",
            root_disk,
            user: None,
            external_mounts: Vec::new(),
        }
    }

    fn disk_capture_fixture(
        root: &Path,
    ) -> microsandbox_runtime::control::DiskCheckpointControlState {
        use microsandbox_image::checkpoint::{DiskGenerationManifest, DiskLayerRef};

        std::fs::create_dir_all(root.join("layers")).unwrap();
        std::fs::write(
            root.join(format!("layers/{CAPTURE_BASE_ID}.raw")),
            b"sealed root",
        )
        .unwrap();
        let disk = DiskGenerationManifest {
            schema: "microsandbox.disk-generation/1".into(),
            volume_id: "root".into(),
            device_id: "vdb".into(),
            generation: 1,
            layers: vec![DiskLayerRef {
                layer_id: CAPTURE_BASE_ID.into(),
                format: "raw".into(),
                file_size: b"sealed root".len() as u64,
                virtual_size: 4096,
                predecessor: None,
                integrity_root: Some(format!("blake3:{}", "a".repeat(64))),
            }],
            head: CAPTURE_BASE_ID.into(),
            pause_generation: 1,
        };
        disk.validate().unwrap();
        microsandbox_runtime::control::DiskCheckpointControlState {
            configuration: None,
            checkpoint_id: "disk_capture".into(),
            path: root.to_path_buf(),
            disk,
            owned_volumes: Vec::new(),
        }
    }

    #[test]
    fn disk_capture_owned_inventory_failure_reclaims_adopted_staging() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("capture");
        let captured = disk_capture_fixture(&root);
        let mount = microsandbox_types::VolumeMount::Owned {
            guest: "/data".into(),
            storage: microsandbox_types::OwnedVolumeStorage::Directory { quota_mib: None },
            options: Default::default(),
            stat_virtualization: microsandbox_types::StatVirtualization::Strict,
            host_permissions: microsandbox_types::HostPermissions::Private,
        };

        let result =
            validate_live_disk_capture(captured, "disk_capture", root.clone(), "vdb", &[mount]);

        assert!(matches!(
            result,
            Err(MicrosandboxError::SnapshotIntegrity(_))
        ));
        assert!(!root.exists());
        assert!(temp.path().exists());
    }

    #[test]
    fn disk_capture_manifest_and_payload_failures_reclaim_adopted_staging() {
        for malformed_manifest in [true, false] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("capture");
            let mut captured = disk_capture_fixture(&root);
            if malformed_manifest {
                captured.disk.generation = 0;
            } else {
                std::fs::remove_file(root.join(format!("layers/{CAPTURE_BASE_ID}.raw"))).unwrap();
            }

            let result =
                validate_live_disk_capture(captured, "disk_capture", root.clone(), "vdb", &[]);

            assert!(matches!(
                result,
                Err(MicrosandboxError::SnapshotIntegrity(_))
            ));
            assert!(!root.exists());
        }
    }

    #[test]
    fn disk_capture_identity_failure_never_adopts_untrusted_staging() {
        for mismatch in ["id", "path", "device"] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("capture");
            let unrelated = temp.path().join("unrelated");
            std::fs::create_dir(&unrelated).unwrap();
            std::fs::write(unrelated.join("keep"), b"unrelated").unwrap();
            let mut captured = disk_capture_fixture(&root);
            match mismatch {
                "id" => captured.checkpoint_id = "other".into(),
                "path" => captured.path = unrelated.clone(),
                "device" => captured.disk.device_id = "vda".into(),
                _ => unreachable!(),
            }

            let result =
                validate_live_disk_capture(captured, "disk_capture", root.clone(), "vdb", &[]);

            assert!(matches!(
                result,
                Err(MicrosandboxError::SnapshotIntegrity(_))
            ));
            assert!(root.join(format!("layers/{CAPTURE_BASE_ID}.raw")).exists());
            assert!(unrelated.join("keep").exists());
        }
    }

    #[test]
    fn disk_capture_success_retains_staging_until_closure_drop() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("capture");
        let captured = disk_capture_fixture(&root);

        let disk =
            validate_live_disk_capture(captured, "disk_capture", root.clone(), "vdb", &[]).unwrap();

        assert!(root.join(format!("layers/{CAPTURE_BASE_ID}.raw")).exists());
        assert_eq!(disk.capture_root.as_deref(), Some(root.as_path()));
        assert_eq!(disk.sources.len(), 1);
        drop(disk);
        assert!(!root.exists());
    }

    #[test]
    fn invalid_capture_keeps_recovery_diagnostic_without_a_trusted_locator() {
        let error = capture_validation_failure(
            MicrosandboxError::SnapshotIntegrity("checkpoint digest mismatch".into()),
            Some("thaw timed out; re-pause failed"),
        );
        assert!(matches!(&error, MicrosandboxError::SnapshotIntegrity(_)));
        let message = error.to_string();
        assert!(message.contains("checkpoint digest mismatch"));
        assert!(message.contains("thaw timed out; re-pause failed"));
        assert!(!message.contains("saved at"));
    }

    /// A real, verifiable checkpoint closure without a VMM or guest process.
    fn captured_fixture(root: &Path, detail: Option<&str>) -> CapturedFullSnapshot {
        use microsandbox_image::checkpoint::{
            CaptureIntent, CheckpointManifest, ContentRef, LocalObjectStore, MemoryCaptureMode,
            MemoryExtent, MemoryExtentContent, MemoryManifest,
        };
        let store = LocalObjectStore::open(root).unwrap();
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
                length: 6,
                content: MemoryExtentContent::Object(ContentRef {
                    object: store.put_bytes(b"memory").unwrap(),
                    object_offset: 0,
                }),
            }],
        };
        let checkpoint = CheckpointManifest {
            schema: "microsandbox.checkpoint/1".into(),
            checkpoint_id: "checkpoint_fixture".into(),
            capture_intent: CaptureIntent::FullSnapshot,
            geometry: microsandbox_image::checkpoint::CheckpointGeometry {
                vcpus: 1,
                max_vcpus: 1,
                memory_mib: 128,
                max_memory_mib: 128,
            },
            architecture: std::env::consts::ARCH.into(),
            pause_generation: 7,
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
        let bytes = checkpoint.to_canonical_bytes().unwrap();
        let checkpoint_root = ObjectId::from_bytes(&bytes).unwrap();
        std::fs::write(root.join("checkpoint.json"), bytes).unwrap();
        CheckpointClosure::open(
            root,
            Some(&checkpoint_root),
            crate::test_support::DEFAULT_FS_STATE_LIMIT,
        )
        .unwrap();
        let manifest = Manifest {
            schema: SCHEMA.into(),
            snapshot_id: SnapshotId::new("snap_00000000000000000000000000000001").unwrap(),
            scope: SnapshotScope::Full,
            state: SnapshotState::Checkpoint(CheckpointSnapshotState {
                checkpoint_id: checkpoint.checkpoint_id.clone(),
                checkpoint_root: checkpoint_root.to_string(),
                restore_intents: vec!["clone".into(), "resume".into()],
                requirements_summary: BTreeMap::new(),
            }),
            capture: SnapshotCapture {
                created_at: "2026-09-10T00:00:00Z".into(),
                source_lineage: Some("box".into()),
                source_checkpoint: Some(checkpoint.checkpoint_id.clone()),
                consistency: SnapshotConsistency::ApplicationConsistent,
            },
            image: ImageRef {
                reference: "docker.io/library/alpine:3.20".into(),
                manifest_digest: format!("sha256:{}", "a".repeat(64)),
            },
            root_disk: SnapshotRootDisk::Tmpfs { size_mib: Some(64) },
            parent: None,
            requires: Vec::new(),
            extensions: BTreeMap::new(),
        };
        manifest.validate().unwrap();
        CapturedFullSnapshot {
            copy_files: false,
            #[cfg(feature = "net")]
            sealed_ca: None,
            checkpoint_path: root.to_path_buf(),
            source_recovery: detail.map(|detail| SnapshotSourceRecoveryError {
                source_sandbox: "box".into(),
                checkpoint_id: checkpoint.checkpoint_id,
                checkpoint_root: checkpoint_root.to_string(),
                checkpoint_path: root.to_path_buf(),
                artifact: None,
                detail: detail.into(),
                publication_error: None,
            }),
            checkpoint_root,
            manifest,
            labels: BTreeMap::new(),
            fs_state_limit: crate::test_support::DEFAULT_FS_STATE_LIMIT,
            _capture_cleanup: None,
            #[cfg(target_os = "linux")]
            _adopted: None,
        }
    }

    #[tokio::test]
    async fn captured_checkpoint_is_not_published_into_a_recreated_group() {
        for (copy_files, detail) in [
            (false, None),
            (true, None),
            (false, Some("source resume failed")),
            (true, Some("source resume failed")),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let local = crate::test_support::local_backend_builder(temp.path().join("home"))
                .build()
                .unwrap();
            fixture_source(&local).await;
            let lineage = super::super::lineage::begin(&local, "box").await.unwrap();
            let source = super::super::source::Source::capture(
                local.db().await.unwrap().write(),
                lineage.sandbox_id(),
                "box",
            )
            .await
            .unwrap();
            let group =
                super::super::group::ensure_capture(&local.snapshots_dir(), "box", source.clone())
                    .await
                    .unwrap();
            let target = super::super::group::CaptureTarget::admit(&group, source.clone())
                .await
                .unwrap();
            let staging = CaptureStaging::new(&local.snapshots_dir(), lineage).unwrap();
            let staged_path = staging.path().join("snapshot");
            let mut captured = captured_fixture(&temp.path().join("checkpoint"), detail);
            captured.copy_files = copy_files;
            let staged = stage_full_snapshot(
                SnapshotDestination {
                    name: "snapshot",
                    path: &staged_path,
                    force: false,
                },
                Some(staging.clone()),
                "box",
                captured,
                staging.path().to_path_buf(),
                Instant::now(),
                0,
            )
            .await
            .unwrap();
            // Reuse the source binding too: comparing only the sandbox ID cannot detect
            // that this name now denotes a different checkpoint history.
            std::fs::remove_dir_all(&group).unwrap();
            super::super::group::ensure_capture(&local.snapshots_dir(), "box", source)
                .await
                .unwrap();
            let group_before = std::fs::read(group.join("group.json")).unwrap();
            let error = publish_snapshot_group(
                &local,
                staged,
                staging,
                (group.clone(), None, Some(target)),
                ("snapshot".into(), false),
                "box",
            )
            .await
            .unwrap_err();
            let publication_error = match (detail, error) {
                (Some(detail), MicrosandboxError::SnapshotSourceRecovery(failure)) => {
                    assert_eq!(failure.detail, detail);
                    assert!(failure.artifact.is_none());
                    failure
                        .publication_error
                        .expect("group publication failure")
                }
                (None, error) => error.to_string(),
                (_, error) => panic!("source recovery details were lost: {error}"),
            };
            assert!(
                publication_error.contains("removed or replaced during capture"),
                "{publication_error}"
            );
            assert_eq!(
                std::fs::read(group.join("group.json")).unwrap(),
                group_before
            );
            assert!(
                super::super::store::list_indexed(&local)
                    .await
                    .unwrap()
                    .is_empty()
            );
            assert!(!staged_path.exists());
            assert!(!std::fs::read_dir(&group).unwrap().any(|entry| {
                entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with("snap_")
            }));
        }
    }

    #[tokio::test]
    async fn recovery_failure_preserves_published_installed_snapshot() {
        for detail in [
            "source resume failed",
            "workload thaw timed out; re-pause failed",
        ] {
            let temp = tempfile::tempdir().unwrap();
            let local = crate::test_support::local_backend_builder(temp.path().join("home"))
                .build()
                .unwrap();
            let captured = captured_fixture(&temp.path().join("checkpoint"), Some(detail));
            let canonical = captured.manifest.to_canonical_bytes().unwrap();
            let root = captured.checkpoint_root.clone();
            let snapshot_id = captured.manifest.snapshot_id.clone();
            fixture_source(&local).await;
            let lineage = super::super::lineage::begin(&local, "box").await.unwrap();
            let source = super::super::source::Source::capture(
                local.db().await.unwrap().write(),
                lineage.sandbox_id(),
                "box",
            )
            .await
            .unwrap();
            let reservation =
                super::super::group::ensure_new_capture(&local.snapshots_dir(), "box", source)
                    .await
                    .unwrap();
            let group = reservation.directory().to_path_buf();
            let staging = CaptureStaging::new(&local.snapshots_dir(), lineage).unwrap();
            let staged_path = staging.path().join("snapshot");
            let staged = stage_full_snapshot(
                SnapshotDestination {
                    name: "snapshot",
                    path: &staged_path,
                    force: false,
                },
                Some(staging.clone()),
                "box",
                captured,
                staging.path().to_path_buf(),
                Instant::now(),
                0,
            )
            .await
            .unwrap();
            assert!(staged.source_recovery.is_some());
            assert!(
                super::super::store::list_indexed(&local)
                    .await
                    .unwrap()
                    .is_empty()
            );
            let error = publish_snapshot_group(
                &local,
                staged,
                staging,
                (group.clone(), Some(reservation), None),
                ("snapshot".into(), false),
                "box",
            )
            .await
            .unwrap_err();
            let destination = group.join(snapshot_id.as_str());
            let MicrosandboxError::SnapshotSourceRecovery(failure) = error else {
                panic!("expected partial failure")
            };
            assert_eq!(failure.detail, detail);
            assert!(failure.publication_error.is_none());
            let artifact = failure.artifact.unwrap();
            assert_eq!(artifact.kind, SnapshotArtifactKind::Installed);
            let outcome = artifact
                .head_update
                .as_ref()
                .expect("published head outcome");
            assert_eq!(outcome.head.as_deref(), Some(snapshot_id.as_str()));
            assert_eq!(outcome.previous, None);
            assert_eq!(
                outcome.reason,
                crate::snapshot::HeadUpdateReason::Initialized
            );
            assert!(outcome.changed);
            assert_eq!(artifact.path, destination);
            assert_ne!(artifact.path, staged_path);
            assert!(!staged_path.exists());
            let indexed = super::super::store::list_indexed(&local).await.unwrap();
            assert_eq!(indexed.len(), 1);
            assert_eq!(
                indexed[0].artifact_path,
                destination.canonicalize().unwrap()
            );
            assert_eq!(
                super::super::group::resolve(&local.snapshots_dir(), "box")
                    .await
                    .unwrap()
                    .canonicalize()
                    .unwrap(),
                destination
            );
            assert_eq!(
                super::super::lineage::begin(&local, "box")
                    .await
                    .unwrap()
                    .parent,
                Some(snapshot_id)
            );
            assert_eq!(
                std::fs::read(destination.join(DESCRIPTOR_FILENAME)).unwrap(),
                canonical
            );
            CheckpointClosure::open(
                destination.join(CHECKPOINT_DIRECTORY),
                Some(&root),
                crate::test_support::DEFAULT_FS_STATE_LIMIT,
            )
            .unwrap();
            CheckpointClosure::open(
                &failure.checkpoint_path,
                Some(&root),
                crate::test_support::DEFAULT_FS_STATE_LIMIT,
            )
            .unwrap();
            let reopened =
                super::super::store::open_snapshot(&local, destination.to_str().unwrap())
                    .await
                    .unwrap();
            assert_eq!(artifact.snapshot_id, reopened.id().to_string());
            assert_eq!(artifact.digest, reopened.digest());
            // Another operation may change the head before the caller handles this error.
            // The captured outcome must still describe the publication that failed recovery.
            super::super::group::change_head(&group, None)
                .await
                .unwrap();
            assert_eq!(outcome.head.as_deref(), Some(artifact.snapshot_id.as_str()));
            let serialized = serde_json::to_value(&artifact).unwrap();
            assert_eq!(serialized["head_update"]["head"], artifact.snapshot_id);
            assert_eq!(serialized["head_update"]["reason"], "initialized");
        }
    }

    #[tokio::test]
    async fn recovery_failure_preserves_published_archive() {
        let temp = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend_builder(temp.path().join("home"))
            .build()
            .unwrap();
        let captured = captured_fixture(
            &temp.path().join("checkpoint"),
            Some("workload thaw failed"),
        );
        let expected = captured.manifest.to_canonical_bytes().unwrap();
        let out = temp.path().join("snapshot.tar");
        fixture_source(&local).await;
        let lineage = super::super::lineage::begin(&local, "box").await.unwrap();
        let error = publish_full_archive(
            SnapshotDestination {
                name: "snapshot",
                path: &out,
                force: false,
            },
            "box",
            captured,
            lineage,
            true,
            Instant::now(),
            0,
        )
        .await
        .unwrap_err();
        let MicrosandboxError::SnapshotSourceRecovery(failure) = error else {
            panic!("expected partial failure")
        };
        assert!(failure.publication_error.is_none());
        let artifact = failure.artifact.unwrap();
        assert_eq!(artifact.kind, SnapshotArtifactKind::Archive);
        assert!(artifact.head_update.is_none());
        assert!(
            serde_json::to_value(&artifact)
                .unwrap()
                .get("head_update")
                .is_none()
        );
        assert_eq!(artifact.path, out);
        let restored = super::super::archive::materialize_archive_for_child(
            &local,
            &out,
            &temp.path().join("child"),
            false,
        )
        .await
        .unwrap();
        assert_eq!(restored.manifest.to_canonical_bytes().unwrap(), expected);
        assert_eq!(artifact.digest, restored.manifest.digest().unwrap());
        assert!(failure.checkpoint_path.join("checkpoint.json").exists());
    }

    #[tokio::test]
    async fn recovery_failure_keeps_original_artifact_and_both_diagnostics_on_publication_error() {
        let temp = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend_builder(temp.path().join("home"))
            .build()
            .unwrap();
        fixture_source(&local).await;
        for archive in [false, true] {
            let captured = captured_fixture(
                &temp.path().join(if archive {
                    "archive-checkpoint"
                } else {
                    "installed-checkpoint"
                }),
                Some("source resume failed"),
            );
            let destination = temp
                .path()
                .join(if archive { "existing.tar" } else { "existing" });
            std::fs::write(&destination, b"previous artifact").unwrap();
            let target = SnapshotDestination {
                name: "snapshot",
                path: &destination,
                force: false,
            };
            let error = if archive {
                let lineage = super::super::lineage::begin(&local, "box").await.unwrap();
                publish_full_archive(target, "box", captured, lineage, true, Instant::now(), 0)
                    .await
                    .unwrap_err()
            } else {
                stage_full_snapshot(
                    target,
                    None,
                    "box",
                    captured,
                    temp.path().to_path_buf(),
                    Instant::now(),
                    0,
                )
                .await
                .unwrap_err()
            };
            let MicrosandboxError::SnapshotSourceRecovery(failure) = error else {
                panic!("expected partial failure")
            };
            assert_eq!(failure.detail, "source resume failed");
            assert!(failure.artifact.is_none());
            assert!(
                failure
                    .publication_error
                    .as_ref()
                    .unwrap()
                    .contains("already exists")
            );
            assert_eq!(std::fs::read(destination).unwrap(), b"previous artifact");
            CheckpointClosure::open(
                &failure.checkpoint_path,
                None,
                crate::test_support::DEFAULT_FS_STATE_LIMIT,
            )
            .unwrap();
        }
    }

    #[tokio::test]
    async fn successful_source_recovery_keeps_existing_success_result() {
        let temp = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend_builder(temp.path().join("home"))
            .build()
            .unwrap();
        fixture_source(&local).await;
        let lineage = super::super::lineage::begin(&local, "box").await.unwrap();
        let captured = captured_fixture(&temp.path().join("checkpoint"), None);
        let out = temp.path().join("snapshot.tar");
        let archive = publish_full_archive(
            SnapshotDestination {
                name: "snapshot",
                path: &out,
                force: false,
            },
            "box",
            captured,
            lineage,
            true,
            Instant::now(),
            0,
        )
        .await
        .unwrap();
        assert_eq!(archive.path(), out);
    }

    #[tokio::test]
    async fn consumed_capture_survives_cancellation_until_the_blocking_copy_finishes() {
        let home = tempfile::tempdir().unwrap();
        let capture = home.path().join("capture");
        std::fs::create_dir(&capture).unwrap();
        std::fs::write(capture.join("object"), b"complete capture").unwrap();
        let local = crate::test_support::local_backend_builder(home.path().join("home"))
            .build()
            .unwrap();
        fixture_source(&local).await;
        let lineage = super::super::lineage::begin(&local, "box").await.unwrap();
        let group = CaptureStaging::new(home.path(), lineage).unwrap();
        let group_path = group.path().to_path_buf();
        let staging = Arc::new(SnapshotStaging {
            directory: tempfile::tempdir_in(group.path()).unwrap(),
            _capture: Some(group),
        });
        let staging_path = staging.path().to_path_buf();
        let (started, ready) = tokio::sync::oneshot::channel();
        let (release, proceed) = std::sync::mpsc::channel();
        let (finished, copied) = tokio::sync::oneshot::channel();
        let source = capture.clone();
        let waiter = tokio::spawn(copy_capture_into_staging(
            staging,
            Some(ConsumedCapture(capture.clone())),
            move |destination| {
                started.send(()).unwrap();
                proceed.recv().unwrap();
                let bytes = std::fs::read(source.join("object"))?;
                std::fs::write(destination.join("object"), &bytes)?;
                finished.send(bytes).unwrap();
                Ok(())
            },
        ));
        ready.await.unwrap();
        waiter.abort();
        assert!(matches!(waiter.await, Err(error) if error.is_cancelled()));
        assert!(capture.is_dir() && staging_path.is_dir() && group_path.is_dir());
        // The enclosing capture must retain its source sequencer after the caller cancels.
        assert!(
            microsandbox_runtime::ipc::try_acquire_snapshot_lineage_guard(
                &local.config().run_dir(),
                "box",
            )
            .unwrap()
            .is_none()
        );

        release.send(()).unwrap();
        assert_eq!(copied.await.unwrap(), b"complete capture");
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while capture.exists() || staging_path.exists() || group_path.exists() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn consumed_capture_requires_resumed_source_and_expected_path() {
        let expected = PathBuf::from("/sandbox/checkpoints/checkpoint_1");
        let owned = consumed_capture(expected.clone(), &expected, false).unwrap();
        assert_eq!(owned.0, expected);
        std::mem::forget(owned);
        assert!(consumed_capture(expected.clone(), &expected, true).is_none());
        assert!(consumed_capture(expected, Path::new("/elsewhere/checkpoint_1"), false).is_none());
    }

    #[tokio::test]
    async fn full_snapshot_publication_removes_its_capture_directory() {
        let temp = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend_builder(temp.path().join("home"))
            .build()
            .unwrap();
        fixture_source(&local).await;
        for (archive, copy_files) in [(false, false), (false, true), (true, false), (true, true)] {
            let case = temp
                .path()
                .join(format!("archive-{archive}-copy-{copy_files}"));
            std::fs::create_dir(&case).unwrap();
            let capture = case.join("capture");
            let mut captured = captured_fixture(&capture, None);
            captured.copy_files = copy_files;
            captured._capture_cleanup = Some(ConsumedCapture(capture.clone()));
            let root = captured.checkpoint_root.clone();
            #[cfg(unix)]
            let source_inode = {
                use std::os::unix::fs::MetadataExt;
                std::fs::metadata(capture.join("checkpoint.json"))
                    .unwrap()
                    .ino()
            };
            let out = case.join(if archive { "out.tar" } else { "out" });
            let target = SnapshotDestination {
                name: "snapshot",
                path: &out,
                force: false,
            };
            if archive {
                let lineage = super::super::lineage::begin(&local, "box").await.unwrap();
                publish_full_archive(target, "box", captured, lineage, true, Instant::now(), 0)
                    .await
                    .unwrap();
                assert!(out.is_file());
            } else {
                stage_full_snapshot(
                    target,
                    None,
                    "box",
                    captured,
                    case.clone(),
                    Instant::now(),
                    0,
                )
                .await
                .unwrap();
                CheckpointClosure::open(
                    out.join(CHECKPOINT_DIRECTORY),
                    Some(&root),
                    crate::test_support::DEFAULT_FS_STATE_LIMIT,
                )
                .unwrap();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    let published_inode =
                        std::fs::metadata(out.join(CHECKPOINT_DIRECTORY).join("checkpoint.json"))
                            .unwrap()
                            .ino();
                    // Cleanup must preserve main's opt-in copy behavior, not silently link.
                    assert_eq!(published_inode == source_inode, !copy_files);
                }
            }
            assert!(!capture.exists());
        }

        let capture = temp.path().join("failed");
        let mut captured = captured_fixture(&capture, None);
        captured._capture_cleanup = Some(ConsumedCapture(capture.clone()));
        assert!(capture.exists());
        let out = temp.path().join("out.tar");
        std::fs::write(&out, b"existing archive").unwrap();
        let target = SnapshotDestination {
            name: "snapshot",
            path: &out,
            force: false,
        };
        let lineage = super::super::lineage::begin(&local, "box").await.unwrap();

        publish_full_archive(target, "box", captured, lineage, true, Instant::now(), 0)
            .await
            .unwrap_err();

        assert!(!capture.exists());
    }

    #[test]
    fn stopped_owned_capture_copies_empty_namespace_and_seals_disk_bytes() {
        use microsandbox_types::{
            HostPermissions, OwnedVolumeStorage, StatVirtualization, VolumeMount,
        };
        let temp = tempfile::tempdir().unwrap();
        let sandbox = temp.path().join("sandbox");
        let source_data = sandbox
            .join("owned-volumes")
            .join(microsandbox_types::owned_volume_mount_id("/cache"))
            .join("data");
        let source_disk = sandbox
            .join("owned-volumes")
            .join(microsandbox_types::owned_volume_mount_id("/data"))
            .join("disk.raw");
        std::fs::create_dir_all(&source_data).unwrap();
        std::fs::create_dir_all(source_disk.parent().unwrap()).unwrap();
        std::fs::write(&source_disk, vec![11; 1024 * 1024]).unwrap();
        let mount = |guest: &str, storage| VolumeMount::Owned {
            guest: guest.into(),
            storage,
            options: Default::default(),
            stat_virtualization: StatVirtualization::Strict,
            host_permissions: HostPermissions::Private,
        };
        let mounts = vec![
            mount("/cache", OwnedVolumeStorage::Directory { quota_mib: None }),
            mount("/data", OwnedVolumeStorage::Disk { capacity_mib: 1 }),
        ];
        let capture = temp.path().join("capture");
        let volumes = capture_stopped_owned_volumes(&sandbox, &capture, &mounts).unwrap();
        std::fs::write(sandbox.join("upper.ext4"), b"stopped root bytes").unwrap();
        let mut disk = snapshot_disk_closure(&sandbox, &SnapshotRootDisk::Managed).unwrap();
        disk.owned_volumes = volumes.clone();
        let manifest = new_file_manifest(
            &disk,
            vec![None],
            "docker.io/library/alpine:3.20".into(),
            format!("sha256:{}", "a".repeat(64)),
            "sandbox",
            SnapshotRootDisk::Managed,
        )
        .unwrap();
        assert_eq!(manifest.owned_volumes().unwrap().len(), 2);
        assert_eq!(
            manifest.capture.consistency,
            SnapshotConsistency::CrashConsistent
        );
        std::fs::write(source_data.join("later"), b"after the cut").unwrap();
        let chain = microsandbox_runtime::checkpoint::load_runtime_owned_disk_chain(
            &sandbox.join("runtime"),
            &microsandbox_types::owned_volume_mount_id("/data"),
        )
        .unwrap()
        .unwrap();
        assert_eq!(chain.layers.len(), 2);
        assert_ne!(
            chain.layers.last().unwrap().path,
            source_disk,
            "the source must write to a new private head after sealing its raw base"
        );
        let artifact = temp.path().join("artifact");
        copy_owned_payloads(&capture, &artifact, &volumes, false).unwrap();
        let directory = microsandbox_filesystem::OwnedDirectorySnapshot::open(
            &artifact.join(volumes[0].directory_path()),
        )
        .unwrap();
        let child = temp.path().join("private-data");
        directory
            .materialize(&artifact.join(volumes[0].directory_path()), &child)
            .unwrap();
        assert_eq!(std::fs::read_dir(child).unwrap().count(), 0);
        let microsandbox_image::snapshot::OwnedVolumeData::Disk { generation } = &volumes[1].data
        else {
            unreachable!()
        };
        assert_eq!(
            std::fs::read(
                artifact
                    .join("layers")
                    .join(format!("{}.raw", generation.head))
            )
            .unwrap(),
            vec![11; 1024 * 1024]
        );

        let copied = temp.path().join("copied-artifact");
        copy_owned_payloads(&capture, &copied, &volumes, true).unwrap();
        let layer = Path::new("layers").join(format!("{}.raw", generation.head));
        assert_eq!(
            std::fs::read(copied.join(&layer)).unwrap(),
            vec![11; 1024 * 1024]
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let captured = std::fs::metadata(capture.join(&layer)).unwrap();
            let linked = std::fs::metadata(artifact.join(&layer)).unwrap();
            let copied = std::fs::metadata(copied.join(&layer)).unwrap();
            assert_eq!(linked.ino(), captured.ino());
            assert_ne!(copied.ino(), captured.ino());
            assert_eq!(copied.permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_file(source_disk).unwrap();
        assert!(
            capture_stopped_owned_volumes(&sandbox, &temp.path().join("missing"), &mounts).is_err()
        );
    }

    fn stopped_async_capture_fixture(sandbox: &Path) -> Vec<microsandbox_types::VolumeMount> {
        use microsandbox_types::{OwnedVolumeStorage, VolumeMount};

        // These capture tests model already protected storage; migration has its own tests.
        std::fs::create_dir_all(sandbox.join("runtime")).unwrap();
        microsandbox_runtime::checkpoint::layout::initialize_new(&sandbox.join("runtime")).unwrap();
        let owned = sandbox.join("owned-volumes");
        let data = owned.join(microsandbox_types::owned_volume_mount_id("/data"));
        let cache = owned
            .join(microsandbox_types::owned_volume_mount_id("/cache"))
            .join("data");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(sandbox.join("upper.ext4"), vec![91; 65536]).unwrap();
        std::fs::write(data.join("disk.raw"), vec![11; 1024 * 1024]).unwrap();
        std::fs::write(cache.join("kept"), b"namespace bytes").unwrap();
        [
            ("/data", OwnedVolumeStorage::Disk { capacity_mib: 1 }),
            ("/cache", OwnedVolumeStorage::Directory { quota_mib: None }),
        ]
        .into_iter()
        .map(|(guest, storage)| VolumeMount::Owned {
            guest: guest.into(),
            storage,
            options: Default::default(),
            stat_virtualization: microsandbox_types::StatVirtualization::Strict,
            host_permissions: microsandbox_types::HostPermissions::Private,
        })
        .collect()
    }

    async fn register_stopped_capture(local: &LocalContext, mounts: &[VolumeMount]) {
        let mut config = SandboxConfig::default();
        config.spec.name = "box".into();
        config.spec.image = RootfsSource::oci("alpine:3.21");
        config.spec.mounts = mounts.to_vec();
        sandbox_entity::ActiveModel {
            name: Set(config.spec.name.clone()),
            config: Set(serde_json::to_string(&config).unwrap()),
            status: Set(SandboxStatus::Stopped),
            ephemeral: Set(false),
            ..Default::default()
        }
        .insert(local.db().await.unwrap().write())
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn retained_capture_rejects_replacement_before_artifact_staging() {
        let temp = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend_builder(temp.path().join("home"))
            .build()
            .unwrap();
        register_stopped_capture(&local, &[]).await;
        std::fs::create_dir_all(local.sandboxes_dir().join("box")).unwrap();
        let config = crate::Checkpoint::ctx(&local)
            .builder("saved")
            .from_sandbox("box")
            .build()
            .unwrap();
        let result = create_snapshot_expected(
            &local,
            config,
            Some(&crate::sandbox::SandboxId::local(i32::MAX)),
        )
        .await;
        assert!(
            matches!(result, Err(MicrosandboxError::SandboxReplaced { .. })),
            "{result:?}"
        );
        assert!(
            !local.snapshots_dir().join("box").exists(),
            "replacement must fail before staging a capture"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn stopped_capture_dispatches_owned_chains_off_the_async_executor() {
        let temp = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend_builder(temp.path().join("home"))
            .build()
            .unwrap();
        let sandbox = local.sandboxes_dir().join("box");
        let mounts = stopped_async_capture_fixture(&sandbox);
        register_stopped_capture(&local, &mounts).await;
        let run = temp.path().join("run");
        let guard = Arc::new(
            microsandbox_runtime::ipc::try_acquire_lifecycle_guard(&run, "box")
                .unwrap()
                .unwrap(),
        );
        for layers in [1, 2] {
            let capture = capture_disk_source(
                &local,
                &sandbox,
                "box",
                1,
                SandboxStatus::Stopped,
                &SnapshotRootDisk::Managed,
                &mounts,
                Some(Arc::clone(&guard)),
                microsandbox_types::GuestFlush::Auto,
            )
            .await
            .unwrap();
            assert!(
                microsandbox_runtime::ipc::try_acquire_lifecycle_guard(&run, "box")
                    .unwrap()
                    .is_none()
            );
            let root = capture.capture_root.clone().unwrap();
            assert!(root.is_dir());
            let generation = capture
                .owned_volumes
                .iter()
                .find_map(|volume| match &volume.data {
                    microsandbox_image::snapshot::OwnedVolumeData::Disk { generation } => {
                        Some(generation)
                    }
                    _ => None,
                })
                .unwrap();
            assert_eq!(generation.layers.len(), layers);
            let mut copy = temp.path().join(format!("copy-{layers}"));
            copy_owned_payloads(&root, &copy, &capture.owned_volumes, false).unwrap();
            let directory = capture
                .owned_volumes
                .iter()
                .find(|volume| {
                    matches!(
                        volume.data,
                        microsandbox_image::snapshot::OwnedVolumeData::Directory { .. }
                    )
                })
                .unwrap();
            copy.push(directory.directory_path());
            microsandbox_filesystem::OwnedDirectorySnapshot::open(&copy).unwrap();
            drop(capture);
            assert!(!root.exists());
        }
        drop(guard);
        // Concurrent fork/exec tests can briefly retain an inherited CLOEXEC handle.
        // Require release within a bound; the held-guard assertions above stay immediate.
        let _reacquired = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                if let Some(guard) =
                    microsandbox_runtime::ipc::try_acquire_lifecycle_guard(&run, "box").unwrap()
                {
                    break guard;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("capture lifecycle ownership did not release");
    }

    #[test]
    fn canceled_stopped_capture_retains_worker_lease_and_reclaims_its_staging() {
        // Occupy the sole blocking worker so cancellation occurs deterministically after the
        // real capture has been dispatched but before it can begin touching disk state.
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap()
            .block_on(async {
                let temp = tempfile::tempdir().unwrap();
                let local = crate::test_support::local_backend_builder(temp.path().join("home"))
                    .build()
                    .unwrap();
                // Finish lazy catalog setup before occupying the only blocking worker.
                // The cancellation below must target a queued disk cut, not catalog opening.
                local.db().await.unwrap();
                let sandbox = local.sandboxes_dir().join("box");
                let mounts = stopped_async_capture_fixture(&sandbox);
                register_stopped_capture(&local, &mounts).await;
                let run = temp.path().join("run");
                let guard = Arc::new(
                    microsandbox_runtime::ipc::try_acquire_lifecycle_guard(&run, "box")
                        .unwrap()
                        .unwrap(),
                );
                let weak = Arc::downgrade(&guard);
                let (started, ready) = tokio::sync::oneshot::channel();
                let (release, wait) = std::sync::mpsc::channel();
                let blocker = tokio::task::spawn_blocking(move || {
                    started.send(()).unwrap();
                    wait.recv_timeout(std::time::Duration::from_secs(5))
                        .unwrap();
                });
                ready.await.unwrap();
                let mut capture = Box::pin(capture_disk_source(
                    &local,
                    &sandbox,
                    "box",
                    1,
                    SandboxStatus::Stopped,
                    &SnapshotRootDisk::Managed,
                    &mounts,
                    Some(Arc::clone(&guard)),
                    microsandbox_types::GuestFlush::Auto,
                ));
                // Ready storage already has a layout marker. Observe the actual storage
                // reservation to ensure cancellation targets the queued capture worker.
                loop {
                    assert!(futures::poll!(capture.as_mut()).is_pending());
                    match crate::context::local::creation::CreationStorage::acquire(&local, "box") {
                        Ok(storage) => drop(storage),
                        Err(error) => {
                            assert!(error.to_string().contains("retry"), "{error}");
                            break;
                        }
                    }
                    tokio::task::yield_now().await;
                }
                drop(capture);
                drop(guard);
                assert!(
                    weak.upgrade().is_some(),
                    "queued worker must retain lifecycle ownership"
                );
                assert!(
                    microsandbox_runtime::ipc::try_acquire_lifecycle_guard(&run, "box")
                        .unwrap()
                        .is_none()
                );
                release.send(()).unwrap();
                blocker.await.unwrap();
                // The sentinel runs after the detached capture on the same one-thread queue.
                tokio::task::spawn_blocking(|| {}).await.unwrap();
                assert!(weak.upgrade().is_none());
                // Unrelated subprocess tests can temporarily inherit this
                // descriptor between fork and exec. The Rust worker is gone;
                // require bounded OS release rather than a zero-latency probe.
                let _reacquired = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                    loop {
                        if let Some(guard) =
                            microsandbox_runtime::ipc::try_acquire_lifecycle_guard(&run, "box")
                                .unwrap()
                        {
                            break guard;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                    }
                })
                .await
                .expect("cancelled capture leaked lifecycle ownership");
                assert!(std::fs::read_dir(&sandbox).unwrap().all(|entry| {
                    !entry
                        .unwrap()
                        .file_name()
                        .to_string_lossy()
                        .starts_with(".owned-disk-snapshot-")
                }));
                let chain = microsandbox_runtime::checkpoint::load_runtime_owned_disk_chain(
                    &sandbox.join("runtime"),
                    &microsandbox_types::owned_volume_mount_id("/data"),
                )
                .unwrap()
                .unwrap();
                assert_eq!(
                    chain.layers.len(),
                    2,
                    "cancellation does not interrupt journal adoption"
                );
            });
    }

    #[test]
    fn snapshot_root_layout_preserves_owned_kinds() {
        assert_eq!(
            snapshot_root_disk(None, "sb").unwrap(),
            SnapshotRootDisk::Managed
        );
        assert_eq!(
            snapshot_root_disk(
                Some(&RootDisk::Managed {
                    size_mib: Some(4096)
                }),
                "sb"
            )
            .unwrap(),
            SnapshotRootDisk::Managed
        );
        assert_eq!(
            snapshot_root_disk(
                Some(&RootDisk::Flat {
                    size_mib: Some(8192),
                    fstype: None,
                    clone: microsandbox_types::FlatClone::Auto,
                }),
                "sb",
            )
            .unwrap(),
            SnapshotRootDisk::Flat
        );
        assert_eq!(
            snapshot_root_disk(
                Some(&RootDisk::Tmpfs {
                    size_mib: Some(256)
                }),
                "sb"
            )
            .unwrap(),
            SnapshotRootDisk::Tmpfs {
                size_mib: Some(256)
            }
        );
    }

    #[test]
    fn disk_image_root_disk_is_rejected_with_a_purposeful_error() {
        let err = snapshot_root_disk(
            Some(&RootDisk::DiskImage {
                path: PathBuf::from("./scratch.img"),
                format: DiskImageFormat::Raw,
                fstype: None,
            }),
            "sb",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("disk-image"), "unexpected error: {err}");
    }

    #[test]
    fn uncaptured_mount_paths_lists_only_host_backed_mounts() {
        let config = SandboxBuilder::new("source")
            .volume("/data//./", |m| m.bind("/host/dir"))
            .volume("/shared", |m| m.named("shared"))
            .volume("/disk", |m| m.disk("/host/disk.img"))
            .volume("/scratch", |m| m.tmpfs())
            .volume("/own", |m| m.owned())
            .config
            .into_config();

        let paths = uncaptured_mount_paths(&config.spec.mounts).unwrap();

        assert_eq!(paths, ["/data", "/shared", "/disk"]);
        assert_eq!(config.spec.mounts[0].guest(), "/data//./");
    }

    #[test]
    fn cancelled_owned_payload_copy_retains_both_staging_owners_until_worker_stops() {
        use std::future::{Future, poll_fn};
        use std::sync::mpsc;
        use std::task::Poll;
        use std::time::Duration;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_time()
            .build()
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend_builder(root.path().join("home"))
            .build()
            .unwrap();
        let lineage = runtime.block_on(async {
            fixture_source(&local).await;
            super::super::lineage::begin(&local, "box").await.unwrap()
        });
        let group = CaptureStaging::new(root.path(), lineage).unwrap();
        let group_path = group.path().to_path_buf();
        let staging = Arc::new(SnapshotStaging {
            directory: tempfile::tempdir_in(group.path()).unwrap(),
            _capture: Some(group.clone()),
        });
        let destination = staging.path().to_path_buf();
        let source = tempfile::tempdir().unwrap().keep();
        let disk = Arc::new(SnapshotDiskClosure {
            _stopped_guard: None,
            configuration: None,
            sources: Vec::new(),
            virtual_size: 1,
            capture_root: Some(source.clone()),
            owned_volumes: Vec::new(),
            copy_files: true,
        });
        let (release, released) = mpsc::channel();
        let (started, start) = mpsc::channel();
        let busy = runtime.spawn_blocking(move || {
            started.send(()).unwrap();
            let _ = released.recv();
        });
        start.recv_timeout(Duration::from_secs(5)).unwrap();
        let mut copying = Box::pin(copy_owned_artifact_payloads(&staging, &disk));
        runtime.block_on(poll_fn(|context| {
            assert!(copying.as_mut().poll(context).is_pending());
            Poll::Ready(())
        }));
        // Dropping the future cancels only its wait. The queued blocking worker owns both
        // roots until copying finishes, so neither root can disappear and be recreated.
        drop(copying);
        drop(staging);
        drop(group);
        drop(disk);
        let retained = destination.exists() && source.exists() && group_path.exists();
        release.send(()).unwrap();
        runtime.block_on(async {
            busy.await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), async {
                while destination.exists() || source.exists() || group_path.exists() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("cancelled copy left staging behind");
        });
        assert!(retained, "queued copy lost a staging owner on cancellation");
    }

    #[test]
    fn captured_external_mounts_follow_the_disk_cut_then_the_live_then_the_saved_config() {
        let running = SandboxBuilder::new("source")
            .volume("/data", |m| m.bind("/host/data"))
            .config
            .into_config();
        let staged = SandboxBuilder::new("source")
            .volume("/new", |m| m.bind("/host/new"))
            .config
            .into_config();
        let cut = SandboxBuilder::new("source")
            .volume("/cut", |m| m.bind("/host/cut"))
            .config
            .into_config();
        let source = |status, active_config: Option<&SandboxConfig>| sandbox_entity::Model {
            id: 1,
            name: "source".into(),
            config: serde_json::to_string(&staged).unwrap(),
            active_config: active_config.map(|config| serde_json::to_string(config).unwrap()),
            caller_config_overrides: None,
            status,
            network_slot: None,
            ephemeral: false,
            created_at: None,
            updated_at: None,
        };
        let mounts = |status, active_config, captured| {
            captured_external_mounts(&source(status, active_config), captured).unwrap()
        };

        // The configuration recorded with the disk cut wins in every state.
        for status in [SandboxStatus::Running, SandboxStatus::Stopped] {
            assert_eq!(mounts(status, Some(&running), Some(&cut)), ["/cut"]);
        }

        // A live sandbox without one is described by its active configuration.
        for status in [SandboxStatus::Running, SandboxStatus::Paused] {
            assert_eq!(mounts(status, Some(&running), None), ["/data"]);
            assert_eq!(mounts(status, None, None), ["/new"]);
        }

        // A stopped sandbox is described by its saved configuration, even when its last
        // run left an active configuration behind.
        for status in [
            SandboxStatus::Stopped,
            SandboxStatus::Crashed,
            SandboxStatus::Created,
        ] {
            assert_eq!(mounts(status, Some(&running), None), ["/new"]);
            assert_eq!(mounts(status, None, None), ["/new"]);
        }
    }

    #[tokio::test]
    async fn artifact_integrity_is_recorded_only_when_requested() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source.ext4");
        std::fs::write(&source, b"snapshot payload").unwrap();
        let disk = Arc::new(SnapshotDiskClosure {
            _stopped_guard: None,
            copy_files: false,
            configuration: None,
            capture_root: None,
            owned_volumes: Vec::new(),
            sources: vec![SnapshotDiskSource {
                path: source,
                format: SnapshotFormat::Raw,
                sealed_layer_id: None,
            }],
            virtual_size: b"snapshot payload".len() as u64,
        });

        let without_dir = Arc::new(SnapshotStaging {
            directory: tempfile::tempdir_in(temp.path()).unwrap(),
            _capture: None,
        });
        let (_, without) = build_artifact(
            &without_dir,
            &disk,
            &BTreeMap::new(),
            false,
            file_metadata(SnapshotRootDisk::Managed),
        )
        .await
        .unwrap();
        assert_eq!(
            without.state.as_file().unwrap().layers[0].payload.integrity,
            None
        );

        let with_dir = Arc::new(SnapshotStaging {
            directory: tempfile::tempdir_in(temp.path()).unwrap(),
            _capture: None,
        });
        let (_, with) = build_artifact(
            &with_dir,
            &disk,
            &BTreeMap::new(),
            true,
            file_metadata(SnapshotRootDisk::Managed),
        )
        .await
        .unwrap();
        assert!(matches!(
            &with.state.as_file().unwrap().layers[0].payload.integrity,
            Some(microsandbox_image::snapshot::UpperIntegrity::FileMerkleBlake3V1 { .. })
        ));
        assert_ne!(
            without.state.as_file().unwrap().layers[0].layer_id,
            with.state.as_file().unwrap().layers[0].layer_id,
            "a mutable stopped source must not reuse an earlier capture's physical identity"
        );
    }

    #[tokio::test]
    async fn live_disk_publication_preserves_sealed_prefix_for_incremental_export() {
        use super::super::archive::{
            SaveOpts, load_snapshot_with_base, save_direct_file_snapshot, save_snapshot,
        };
        use microsandbox_image::checkpoint::{
            DiskLayerExportPlan, DiskLayerRef, sparse_file_integrity,
        };

        for (root_disk, device) in [
            (SnapshotRootDisk::Managed, "vdb"),
            (SnapshotRootDisk::Flat, "vda"),
        ] {
            for record_integrity in [false, true] {
                let temp = tempfile::tempdir().unwrap();
                let local = crate::test_support::local_backend_builder(temp.path().join("home"))
                    .build()
                    .unwrap();
                let base_cut = temp.path().join("base-cut");
                let mut base = disk_capture_fixture(&base_cut);
                let raw_path = base_cut.join(format!("layers/{CAPTURE_BASE_ID}.raw"));
                std::fs::write(&raw_path, vec![91; 65536]).unwrap();
                base.disk.device_id = device.into();
                base.disk.layers[0].virtual_size = 65536;
                base.disk.layers[0].file_size = std::fs::metadata(&raw_path).unwrap().len();
                base.disk.layers[0].integrity_root =
                    Some(sparse_file_integrity(&raw_path).unwrap().root);
                let generation = base.disk.clone();
                let base = validate_live_disk_capture(base, "disk_capture", base_cut, device, &[])
                    .unwrap();
                let base = Arc::new(base);

                let head_cut = temp.path().join("head-cut");
                let mut head = disk_capture_fixture(&head_cut);
                let head_raw = head_cut.join(format!("layers/{CAPTURE_BASE_ID}.raw"));
                std::fs::copy(&raw_path, &head_raw).unwrap();
                let head_id = "layer_00000000000000000000000000000002";
                let head_path = head_cut.join(format!("layers/{head_id}.qcow2"));
                microsandbox_image::checkpoint::create_qcow2_overlay(
                    &head_path, 65536, &head_raw, "raw",
                )
                .await
                .unwrap();
                head.disk = generation;
                head.disk.generation = 2;
                head.disk.pause_generation = 2;
                head.disk.head = head_id.into();
                head.disk.layers.push(DiskLayerRef {
                    layer_id: head_id.into(),
                    format: "qcow2".into(),
                    virtual_size: 65536,
                    predecessor: Some(CAPTURE_BASE_ID.into()),
                    file_size: std::fs::metadata(&head_path).unwrap().len(),
                    integrity_root: Some(sparse_file_integrity(&head_path).unwrap().root),
                });
                let head = validate_live_disk_capture(head, "disk_capture", head_cut, device, &[])
                    .unwrap();
                let head = Arc::new(head);
                let source_bytes = head
                    .sources
                    .iter()
                    .map(|source| std::fs::read(&source.path).unwrap())
                    .collect::<Vec<_>>();
                let mut manifests = Vec::new();
                let base_stage = Arc::new(SnapshotStaging {
                    directory: tempfile::tempdir_in(temp.path()).unwrap(),
                    _capture: None,
                });
                let head_stage = Arc::new(SnapshotStaging {
                    directory: tempfile::tempdir_in(temp.path()).unwrap(),
                    _capture: None,
                });
                let base_dir = base_stage.path().to_path_buf();
                let head_dir = head_stage.path().to_path_buf();
                for (directory, cut) in [(&base_stage, &base), (&head_stage, &head)] {
                    let (_, manifest) = build_artifact(
                        directory,
                        cut,
                        &BTreeMap::new(),
                        record_integrity,
                        file_metadata(root_disk.clone()),
                    )
                    .await
                    .unwrap();
                    manifests.push(manifest);
                }
                let base_file = manifests[0].state.as_file().unwrap();
                let head_file = manifests[1].state.as_file().unwrap();
                assert_eq!(base_file.layers[0].layer_id.as_str(), CAPTURE_BASE_ID);
                assert_eq!(head_file.head.as_str(), head_id);
                assert_eq!(
                    DiskLayerExportPlan::since(&head_file.layers, &base_file.layers)
                        .unwrap()
                        .required(),
                    0..1,
                );
                // Direct creation takes a separate descriptor path but must retain the same IDs.
                let direct = new_file_manifest(
                    &head,
                    head_file
                        .layers
                        .iter()
                        .map(|layer| layer.payload.integrity.clone())
                        .collect(),
                    manifests[1].image.reference.clone(),
                    manifests[1].image.manifest_digest.clone(),
                    "box",
                    root_disk.clone(),
                )
                .unwrap();
                assert_eq!(direct.state.as_file().unwrap().layers, head_file.layers);
                let direct_archive = temp.path().join("direct.msb");
                save_direct_file_snapshot(
                    &direct,
                    &BTreeMap::new(),
                    "direct",
                    &head
                        .sources
                        .iter()
                        .map(|source| source.path.clone())
                        .collect::<Vec<_>>(),
                    None,
                    &direct_archive,
                    true,
                    false,
                )
                .await
                .unwrap();
                let baseline = temp.path().join("base.msb");
                let delta = temp.path().join("delta.msb");
                save_snapshot(
                    &local,
                    base_dir.to_str().unwrap(),
                    &baseline,
                    SaveOpts {
                        plain_tar: true,
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
                save_snapshot(
                    &local,
                    head_dir.to_str().unwrap(),
                    &delta,
                    SaveOpts {
                        plain_tar: true,
                        since: Some(base_dir.to_str().unwrap().into()),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
                // Neither writer may rebase or otherwise modify a shared sealed source inode.
                for (source, expected) in head.sources.iter().zip(&source_bytes) {
                    assert_eq!(&std::fs::read(&source.path).unwrap(), expected);
                }
                drop(base);
                drop(head);
                std::fs::remove_dir_all(&base_dir).unwrap();
                std::fs::remove_dir_all(&head_dir).unwrap();
                assert!(
                    load_snapshot_with_base(&local, &delta, None, None)
                        .await
                        .is_err()
                );
                for (archive, base) in [
                    (&delta, Some(baseline.to_str().unwrap())),
                    (&direct_archive, None),
                ] {
                    let loaded = load_snapshot_with_base(&local, archive, None, base)
                        .await
                        .unwrap();
                    let loaded =
                        super::super::store::open_snapshot(&local, loaded.path().to_str().unwrap())
                            .await
                            .unwrap();
                    loaded
                        .verify(crate::test_support::DEFAULT_FS_STATE_LIMIT)
                        .await
                        .unwrap();
                    let file = loaded.manifest().state.as_file().unwrap();
                    assert_eq!(file.layers, head_file.layers);
                    for (layer, expected) in file.layers.iter().zip(&source_bytes) {
                        assert_eq!(
                            &std::fs::read(loaded.path().join(file.layer_path(layer))).unwrap(),
                            expected
                        );
                    }
                    let sources = file
                        .layers
                        .iter()
                        .map(
                            |layer| microsandbox_runtime::launch::RootfsUpperLayerConfig {
                                path: loaded.path().join(file.layer_path(layer)),
                                format: match layer.format {
                                    SnapshotFormat::Raw => "raw",
                                    SnapshotFormat::Qcow2 => "qcow2",
                                }
                                .into(),
                            },
                        )
                        .collect::<Vec<_>>();
                    let child = super::super::restore::materialize_file_snapshot_for_child(
                        &sources,
                        file.virtual_size,
                        &CreationStorage::for_test(
                            temp.path().join(format!("child-{}", loaded.id())),
                        ),
                        &root_disk,
                    )
                    .await
                    .unwrap();
                    assert_eq!(child.upper_layers.len(), 3);
                    assert_eq!(
                        std::fs::read(&child.upper_layers[0].path).unwrap(),
                        source_bytes[0]
                    );
                    // Child rebasing is private; published archive members remain byte-identical.
                    for (source, expected) in sources.iter().zip(&source_bytes) {
                        assert_eq!(&std::fs::read(&source.path).unwrap(), expected);
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn artifact_preserves_an_ordered_raw_qcow_disk_closure() {
        let temp = tempfile::tempdir().unwrap();
        let raw = temp.path().join("root.raw");
        let qcow = temp.path().join("generation.qcow2");
        let raw_file = std::fs::File::create(&raw).unwrap();
        raw_file.set_len(4096).unwrap();
        microsandbox_image::checkpoint::create_qcow2_overlay(&qcow, 4096, &raw, "raw")
            .await
            .unwrap();
        let disk = Arc::new(SnapshotDiskClosure {
            _stopped_guard: None,
            copy_files: false,
            configuration: None,
            capture_root: None,
            owned_volumes: Vec::new(),
            sources: vec![
                SnapshotDiskSource {
                    path: raw,
                    format: SnapshotFormat::Raw,
                    sealed_layer_id: None,
                },
                SnapshotDiskSource {
                    path: qcow,
                    format: SnapshotFormat::Qcow2,
                    sealed_layer_id: None,
                },
            ],
            virtual_size: 4096,
        });
        let artifact_stage = Arc::new(SnapshotStaging {
            directory: tempfile::tempdir_in(temp.path()).unwrap(),
            _capture: None,
        });
        let artifact = artifact_stage.path().to_path_buf();

        let (_, manifest) = build_artifact(
            &artifact_stage,
            &disk,
            &BTreeMap::new(),
            true,
            file_metadata(SnapshotRootDisk::Flat),
        )
        .await
        .unwrap();

        let file = manifest.state.as_file().unwrap();
        assert_eq!(file.disk_format, SnapshotFormat::Qcow2);
        assert_eq!(file.layers.len(), 2);
        assert_eq!(file.layers[0].format, SnapshotFormat::Raw);
        assert_eq!(file.layers[1].format, SnapshotFormat::Qcow2);
        assert_eq!(
            file.layers[1].backing,
            Some(file.layers[0].layer_id.clone())
        );
        assert_eq!(file.head, file.layers[1].layer_id);
        let Some(microsandbox_image::snapshot::UpperIntegrity::FileMerkleBlake3V1 {
            logical_size,
            ..
        }) = &file.layers[1].payload.integrity
        else {
            panic!("qcow layer is missing BLAKE3 integrity");
        };
        assert_eq!(
            *logical_size,
            std::fs::metadata(&disk.sources[1].path).unwrap().len()
        );
        assert_ne!(*logical_size, file.virtual_size);
        let captured_qcow = artifact.join(file.layer_path(&file.layers[1]));
        let captured_backing = artifact.join(file.layer_path(&file.layers[0]));
        let prefix = microsandbox_image::checkpoint::relocated_qcow2_header(
            &disk.sources[1].path,
            &captured_backing,
        )
        .unwrap();
        assert_eq!(
            super::super::verify::compute_merkle_integrity_with_prefix(
                &disk.sources[1].path,
                prefix
            )
            .await
            .unwrap(),
            super::super::verify::compute_merkle_integrity(&captured_qcow)
                .await
                .unwrap(),
        );
    }

    #[test]
    fn checkpoint_materialization_copies_only_the_published_closure_shape() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let destination = temp.path().join("destination");
        std::fs::create_dir_all(source.join("objects/sha256/aa")).unwrap();
        std::fs::create_dir_all(source.join("layers")).unwrap();
        std::fs::write(source.join("objects/sha256/aa/object"), b"memory").unwrap();
        std::fs::write(source.join("layers/layer.qcow2"), b"disk").unwrap();
        std::fs::write(source.join("checkpoint.json"), b"root").unwrap();
        std::fs::write(source.join("runtime-private.json"), b"ignored").unwrap();

        materialize_checkpoint_closure(&source, &destination, false).unwrap();

        assert_eq!(
            std::fs::read(destination.join("objects/sha256/aa/object")).unwrap(),
            b"memory"
        );
        assert_eq!(
            std::fs::read(destination.join("layers/layer.qcow2")).unwrap(),
            b"disk"
        );
        assert_eq!(
            std::fs::read(destination.join("checkpoint.json")).unwrap(),
            b"root"
        );
        assert!(!destination.join("runtime-private.json").exists());

        let copied = temp.path().join("copied");
        materialize_checkpoint_closure(&source, &copied, true).unwrap();
        for member in [
            "objects/sha256/aa/object",
            "layers/layer.qcow2",
            "checkpoint.json",
        ] {
            let original = source.join(member);
            let saved = std::fs::read(&original).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                assert_eq!(
                    std::fs::metadata(&original).unwrap().ino(),
                    std::fs::metadata(destination.join(member)).unwrap().ino()
                );
                let copy = std::fs::metadata(copied.join(member)).unwrap();
                assert_ne!(std::fs::metadata(&original).unwrap().ino(), copy.ino());
                assert_eq!(copy.permissions().mode() & 0o777, 0o600);
            }
            std::fs::write(&original, b"changed").unwrap();
            assert_eq!(std::fs::read(copied.join(member)).unwrap(), saved);
        }
    }

    #[cfg(unix)]
    #[test]
    fn checkpoint_materialization_rejects_symlink_members() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let destination = temp.path().join("destination");
        std::fs::create_dir_all(source.join("objects")).unwrap();
        std::fs::write(source.join("outside"), b"outside").unwrap();
        symlink(source.join("outside"), source.join("objects/member")).unwrap();
        std::fs::write(source.join("checkpoint.json"), b"root").unwrap();

        let error = materialize_checkpoint_closure(&source, &destination, false).unwrap_err();

        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn snapshot_promotion_replaces_only_after_staging_is_complete() {
        let temp = tempfile::tempdir().unwrap();
        let destination = temp.path().join("snapshot");
        let staging = Arc::new(SnapshotStaging {
            directory: tempfile::tempdir_in(temp.path()).unwrap(),
            _capture: None,
        });
        let staging_path = staging.path().to_path_buf();
        std::fs::create_dir(&destination).unwrap();
        std::fs::write(destination.join("payload"), b"old").unwrap();
        std::fs::write(staging_path.join("payload"), b"new").unwrap();

        promote_snapshot_directory(&staging, &destination, true)
            .await
            .unwrap();

        assert_eq!(std::fs::read(destination.join("payload")).unwrap(), b"new");
        assert!(!staging_path.exists());
        let hidden_entries = std::fs::read_dir(temp.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".snapshot.")
            })
            .count();
        assert_eq!(hidden_entries, 0);
    }

    #[tokio::test]
    async fn snapshot_promotion_without_force_preserves_both_artifacts() {
        let temp = tempfile::tempdir().unwrap();
        let destination = temp.path().join("snapshot");
        let staging = Arc::new(SnapshotStaging {
            directory: tempfile::tempdir_in(temp.path()).unwrap(),
            _capture: None,
        });
        let staging_path = staging.path().to_path_buf();
        std::fs::create_dir(&destination).unwrap();
        std::fs::write(destination.join("payload"), b"old").unwrap();
        std::fs::write(staging_path.join("payload"), b"new").unwrap();

        let error = promote_snapshot_directory(&staging, &destination, false)
            .await
            .unwrap_err();

        assert!(matches!(error, MicrosandboxError::SnapshotAlreadyExists(_)));
        assert_eq!(std::fs::read(destination.join("payload")).unwrap(), b"old");
        assert_eq!(std::fs::read(staging_path.join("payload")).unwrap(), b"new");
    }
}
