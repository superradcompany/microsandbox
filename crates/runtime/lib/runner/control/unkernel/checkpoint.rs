//! Full and disk-only live checkpoint capture for `unkernel` sandboxes.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io;
use std::num::{NonZeroU8, NonZeroU32};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use microsandbox_image::checkpoint::{
    CaptureIntent, CheckpointGeometry, CheckpointManifest, ContentRef, LocalObjectStore,
    MemoryCaptureMode, MemoryExtent, MemoryExtentContent, MemoryManifest,
};
use microsandbox_image::snapshot::OwnedVolumeCapture;
use microsandbox_protocol::AGENT_BACKEND_WASM;
use microsandbox_protocol::bootstrap::BootstrapMountFlags;
use microsandbox_protocol::control::{
    CheckpointCaptureIntent, CheckpointCreate, CheckpointResult, CheckpointState, ControlError,
    DiskCheckpointCreate, DiskCheckpointState, JsonControlResponse,
};
use microsandbox_types::GuestFlush;
use microsandbox_types::snapshot::disk::DiskGenerationManifest;
use microsandbox_utils::private_file;
use serde_json::json;

use super::handler::{GuestFreeze, UnkernelControlHandler, UnkernelOwnedVolumeSource};
use crate::backend::{
    MAX_SNAPSHOT_ATTEMPT_ID_BYTES, UNKERNEL_CHECKPOINT_MEMORY, UnkernelCheckpointManifest,
    UnkernelDiskTopologyEntry, WorkerControlClient,
};
use crate::checkpoint::write_private_file;
use crate::retention::{
    ConfigurationCaptureContext, ConfigurationCaptureObservation, FrozenAllocation, FrozenCapacity,
    PreparedConfigurationReceipt, ReceiptStagingReservation, disk_configuration_root,
};
use crate::runner::control::handler::{Reply, Response};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

pub(super) struct CapturedSnapshotState {
    pub(super) freeze_attempt: Option<String>,
    pub(super) bytes: u64,
    pub(super) disks: Vec<DiskGenerationManifest>,
    pub(super) owned_volumes: Vec<OwnedVolumeCapture>,
    pub(super) disk_topology: Vec<UnkernelDiskTopologyEntry>,
    pub(super) pause_generation: u64,
    pub(super) available_mounts_synced: bool,
}

/// Removes an exclusively claimed capture directory if publication does not complete.
struct CaptureDirGuard(Option<PathBuf>);

/// Negotiated configuration-retention evidence flags for a checkpoint request.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct RetentionRequest {
    pub(super) retain_configuration: bool,
    pub(super) storage: bool,
    pub(super) block_capacity: bool,
    pub(super) exec_limits: bool,
    pub(super) freeze_resources: bool,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl CaptureDirGuard {
    fn commit(&mut self) {
        self.0 = None;
    }
}

impl UnkernelControlHandler {
    pub(super) fn parse_retention_request(
        retain_configuration: Option<bool>,
        retain_configuration_block_capacity: Option<bool>,
        retain_configuration_exec_limits: Option<bool>,
        retain_configuration_freeze_resources: Option<bool>,
        retain_configuration_storage: Option<bool>,
    ) -> Result<RetentionRequest, String> {
        if retain_configuration_block_capacity == Some(true)
            && retain_configuration_storage != Some(true)
        {
            return Err("block capacity requires mounted storage evidence".into());
        }
        if (retain_configuration_storage == Some(true)
            || retain_configuration_exec_limits == Some(true)
            || retain_configuration_freeze_resources == Some(true))
            && retain_configuration != Some(true)
        {
            return Err("optional evidence requires configuration capture".into());
        }
        Ok(RetentionRequest {
            retain_configuration: retain_configuration == Some(true),
            storage: retain_configuration_storage == Some(true),
            block_capacity: retain_configuration_block_capacity == Some(true),
            exec_limits: retain_configuration_exec_limits == Some(true),
            freeze_resources: retain_configuration_freeze_resources == Some(true),
        })
    }

    pub(super) fn validate_safe_id(id: &str, label: &str) -> Result<(), String> {
        if id.is_empty()
            || id.len() > MAX_SNAPSHOT_ATTEMPT_ID_BYTES
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(format!(
                "{label} must be 1-{MAX_SNAPSHOT_ATTEMPT_ID_BYTES} ASCII letters, digits, '-' or '_'"
            ));
        }
        Ok(())
    }

    pub(super) fn handle_checkpoint_create(&self, request: CheckpointCreate) -> Response {
        let Some(worker) = &self.worker_client else {
            return Response::error(
                ControlError::rejected(
                    "unsupported_operation",
                    "wasm worker control socket is unavailable for checkpointing",
                ),
                "wasm worker control socket is unavailable for checkpointing",
            );
        };

        let retention = match Self::parse_retention_request(
            request.retain_configuration,
            request.retain_configuration_block_capacity,
            request.retain_configuration_exec_limits,
            request.retain_configuration_freeze_resources,
            request.retain_configuration_storage,
        ) {
            Ok(retention) => retention,
            Err(msg) => {
                return Response::error(ControlError::rejected("invalid_request", &msg), msg);
            }
        };

        let checkpoint_id = request.checkpoint_id;
        if let Err(msg) = Self::validate_safe_id(&checkpoint_id, "checkpoint id") {
            return Response::error(ControlError::rejected("invalid_request", &msg), msg);
        }
        let receipt_reservation = match self.reserve_capture_receipt(&checkpoint_id, retention) {
            Ok(reservation) => reservation,
            Err(msg) => {
                return Response::error(ControlError::rejected("checkpoint_failed", &msg), msg);
            }
        };

        let dir = self.checkpoints_dir.join(&checkpoint_id);
        let mut dir_guard = match self.create_capture_dir(&dir) {
            Ok(guard) => guard,
            Err(msg) => {
                return Response::error(ControlError::rejected("checkpoint_failed", &msg), msg);
            }
        };

        let memory_tmp = dir.join(format!(
            "{UNKERNEL_CHECKPOINT_MEMORY}.tmp.{}",
            std::process::id()
        ));
        // Park publishes the checkpoint and returns its reply before the caller
        // stops the sandbox, matching `CheckpointCoordinator::capture`.
        // Configuration and script evidence is observed and revalidated inside
        // the frozen capture window before thaw.
        let intent = match request.intent {
            CheckpointCaptureIntent::FullSnapshot => CaptureIntent::FullSnapshot,
            CheckpointCaptureIntent::Park => CaptureIntent::Park,
            CheckpointCaptureIntent::TransparentTransfer => CaptureIntent::TransparentTransfer,
        };
        let (state, recovery_error) = match self.capture_live_with_finalize(
            worker,
            &checkpoint_id,
            &dir,
            Some(&memory_tmp),
            request.guest_flush,
            request.record_integrity,
            retention,
            |captured, observation| {
                let CapturedSnapshotState {
                    freeze_attempt,
                    bytes,
                    disks,
                    owned_volumes,
                    disk_topology,
                    pause_generation,
                    available_mounts_synced,
                } = captured;

                // Publish a canonical content-addressed `CheckpointClosure` (`checkpoint.json` +
                // `objects/` + `layers/`) so full snapshot creation, verification, export/import,
                // and restore all work through the standard Microsandbox checkpoint pipeline.
                let store = LocalObjectStore::open(&dir).map_err(|err| {
                    let _ = fs::remove_file(&memory_tmp);
                    format!("open checkpoint object store: {err}")
                })?;
                let memory_bytes = match fs::read(&memory_tmp) {
                    Ok(data) => {
                        let _ = fs::remove_file(&memory_tmp);
                        data
                    }
                    Err(err) => {
                        let _ = fs::remove_file(&memory_tmp);
                        return Err(format!("read captured wasm snapshot: {err}"));
                    }
                };
                let memory_object_id = store
                    .put_bytes(&memory_bytes)
                    .map_err(|err| format!("store wasm memory snapshot object: {err}"))?;

                let memory_manifest = MemoryManifest {
                    schema: "microsandbox.memory/1".into(),
                    architecture: env::consts::ARCH.into(),
                    guest_page_size: 4096,
                    topology_generation: 1,
                    generation: pause_generation.max(1),
                    capture_mode: MemoryCaptureMode::Full,
                    pause_generation,
                    extents: vec![MemoryExtent {
                        start: 0,
                        length: memory_bytes.len() as u64,
                        content: MemoryExtentContent::Object(ContentRef {
                            object: memory_object_id.clone(),
                            object_offset: 0,
                        }),
                    }],
                };
                let memory_manifest_id = memory_manifest
                    .to_canonical_bytes()
                    .map_err(|e| e.to_string())
                    .and_then(|b| store.put_bytes(&b).map_err(|e| e.to_string()))?;

                let live_cpus = self.current_vcpus();
                let live_memory_mib = self.current_memory_mib();
                let actual_cpus = self.actual_vcpus_u8();
                let actual_memory_mib = self.actual_memory_mib_u32();
                let uk_manifest = UnkernelCheckpointManifest {
                    backend: AGENT_BACKEND_WASM.to_owned(),
                    version: 1,
                    workload_frozen: freeze_attempt.is_some(),
                    freeze_attempt,
                    checkpoint_id: checkpoint_id.clone(),
                    memory_file: memory_object_id.to_string(),
                    memory_bytes: bytes,
                    cpus: live_cpus,
                    memory_mib: live_memory_mib,
                    live_cpus: Some(live_cpus),
                    live_memory_mib: Some(live_memory_mib),
                    actual_cpus: Some(actual_cpus),
                    actual_memory_mib: Some(actual_memory_mib),
                    disks: disk_topology,
                };
                let execution_id = serde_json::to_vec_pretty(&uk_manifest)
                    .map_err(|e| e.to_string())
                    .and_then(|b| store.put_bytes(&b).map_err(|e| e.to_string()))?;

                let mut disk_ids = Vec::with_capacity(disks.len());
                for disk in &disks {
                    let id = disk
                        .to_canonical_bytes()
                        .map_err(|e| e.to_string())
                        .and_then(|b| store.put_bytes(&b).map_err(|e| e.to_string()))?;
                    disk_ids.push(id);
                }

                let checkpoint_manifest = CheckpointManifest {
                    schema: "microsandbox.checkpoint/1".into(),
                    checkpoint_id: checkpoint_id.clone(),
                    capture_intent: intent,
                    architecture: env::consts::ARCH.into(),
                    geometry: CheckpointGeometry {
                        vcpus: self.boot_vcpus,
                        max_vcpus: self.max_vcpus.max(self.boot_vcpus),
                        memory_mib: self.boot_memory_mib,
                        max_memory_mib: self.max_memory_mib.max(self.boot_memory_mib),
                    },
                    pause_generation,
                    execution_state: execution_id,
                    memory: memory_manifest_id,
                    disks: disk_ids,
                    owned_volumes,
                    devices: Vec::new(),
                    resources: self.captured_resources(available_mounts_synced),
                    requires: Vec::new(),
                };
                let checkpoint_bytes = checkpoint_manifest
                    .to_canonical_bytes()
                    .map_err(|err| format!("serialize canonical checkpoint manifest: {err}"))?;
                let checkpoint_root = store
                    .put_bytes(&checkpoint_bytes)
                    .map_err(|err| format!("store checkpoint root object: {err}"))?;
                let checkpoint_json_path = dir.join("checkpoint.json");
                write_private_file(&checkpoint_json_path, &checkpoint_bytes).map_err(|err| {
                    format!(
                        "write checkpoint manifest {}: {err}",
                        checkpoint_json_path.display()
                    )
                })?;

                let checkpoint_root_str = checkpoint_root.to_string();
                let configuration = self
                    .prepare_observed_configuration_receipt(
                        &checkpoint_id,
                        &format!("full:{checkpoint_root_str}"),
                        observation,
                        receipt_reservation,
                    )?
                    .map(PreparedConfigurationReceipt::publish);
                dir_guard.commit();

                Ok(CheckpointState {
                    configuration,
                    checkpoint_id: checkpoint_id.clone(),
                    checkpoint_root: checkpoint_root_str,
                    path: dir.clone(),
                    memory_mode: "full".into(),
                    memory_logical_bytes: u64::from(live_memory_mib) << 20,
                    memory_emitted_bytes: bytes,
                })
            },
        ) {
            Ok(outcome) => outcome,
            Err(msg) => {
                return Response::error(ControlError::rejected("checkpoint_failed", &msg), msg);
            }
        };
        Response {
            json: JsonControlResponse {
                ok: recovery_error.is_none(),
                error: recovery_error.clone(),
                ..Default::default()
            },
            framed: Reply::Checkpoint(CheckpointResult {
                checkpoint: Some(state),
                recovery_error,
            }),
        }
    }

    pub(super) fn handle_disk_checkpoint_create(&self, request: DiskCheckpointCreate) -> Response {
        let (Some(worker), Some(disk_auth)) = (&self.worker_client, &self.disk_authority) else {
            return Response::error(
                ControlError::rejected(
                    "unsupported_operation",
                    "disk checkpoints require an active wasm disk authority",
                ),
                "disk checkpoints require an active wasm disk authority",
            );
        };

        let retention = match Self::parse_retention_request(
            request.retain_configuration,
            request.retain_configuration_block_capacity,
            request.retain_configuration_exec_limits,
            request.retain_configuration_freeze_resources,
            request.retain_configuration_storage,
        ) {
            Ok(retention) => retention,
            Err(msg) => {
                return Response::error(ControlError::rejected("invalid_request", &msg), msg);
            }
        };

        let checkpoint_id = request.checkpoint_id;
        if let Err(msg) = Self::validate_safe_id(&checkpoint_id, "checkpoint id") {
            return Response::error(ControlError::rejected("invalid_request", &msg), msg);
        }

        if disk_auth.root_guest_name.is_none() {
            let msg = "no writable root disk attached to wasm sandbox";
            return Response::error(
                ControlError::rejected("disk_checkpoint_unavailable", msg),
                msg,
            );
        }
        let receipt_reservation = match self.reserve_capture_receipt(&checkpoint_id, retention) {
            Ok(reservation) => reservation,
            Err(msg) => {
                return Response::error(
                    ControlError::rejected("disk_checkpoint_failed", &msg),
                    msg,
                );
            }
        };
        let dir = self.checkpoints_dir.join(&checkpoint_id);
        let mut dir_guard = match self.create_capture_dir(&dir) {
            Ok(guard) => guard,
            Err(msg) => {
                return Response::error(
                    ControlError::rejected("disk_checkpoint_failed", &msg),
                    msg,
                );
            }
        };
        let ((disk_manifest, owned_volumes, prepared_receipt), recovery_error) = match self
            .capture_live_with_finalize(
                worker,
                &checkpoint_id,
                &dir,
                None,
                request.guest_flush,
                false,
                retention,
                |mut captured, observation| {
                    let disk_manifest = captured.disks.remove(0);
                    let owned_volumes = captured.owned_volumes;

                    let manifest_path = dir.join("disk-generation.json");
                    serde_json::to_vec_pretty(&disk_manifest)
                        .map_err(|e| e.to_string())
                        .and_then(|bytes| {
                            write_private_file(&manifest_path, &bytes).map_err(|e| e.to_string())
                        })
                        .map_err(|err| format!("write disk generation manifest: {err}"))?;

                    let config_root = disk_configuration_root(&disk_manifest)
                        .map_err(|err| format!("compute disk configuration root: {err}"))?;
                    let prepared_receipt = self.prepare_observed_configuration_receipt(
                        &checkpoint_id,
                        &config_root,
                        observation,
                        receipt_reservation,
                    )?;

                    Ok((disk_manifest, owned_volumes, prepared_receipt))
                },
            ) {
            Ok(outcome) => outcome,
            Err(err) => {
                return Response::error(
                    ControlError::rejected("disk_checkpoint_failed", &err),
                    err,
                );
            }
        };
        if let Some(err) = recovery_error {
            // Disk checkpoint replies cannot carry a partial recovery error;
            // drop `prepared_receipt` and `dir_guard` so neither artifact is stranded.
            return Response::error(ControlError::rejected("disk_checkpoint_failed", &err), err);
        }
        let configuration = prepared_receipt.map(PreparedConfigurationReceipt::publish);
        dir_guard.commit();

        let state = DiskCheckpointState {
            configuration,
            checkpoint_id,
            path: dir,
            disk: disk_manifest,
            owned_volumes,
        };
        Response {
            json: JsonControlResponse {
                ok: true,
                ..Default::default()
            },
            framed: Reply::DiskCheckpoint(state),
        }
    }

    /// Keep the input gate, workload latch and worker hold nested in that order.
    /// A disk-only capture needs the same guest barrier but has no memory image.
    pub(super) fn capture_live(
        &self,
        worker: &WorkerControlClient,
        attempt: &str,
        dir: &Path,
        memory: Option<&Path>,
        policy: Option<GuestFlush>,
        record_integrity: bool,
    ) -> Result<CapturedSnapshotState, String> {
        let (captured, recovery_error) = self.capture_live_with_finalize(
            worker,
            attempt,
            dir,
            memory,
            policy,
            record_integrity,
            RetentionRequest::default(),
            |captured, _| Ok(captured),
        )?;
        if let Some(err) = recovery_error {
            return Err(err);
        }
        Ok(captured)
    }

    fn reserve_capture_receipt(
        &self,
        checkpoint_id: &str,
        retention: RetentionRequest,
    ) -> Result<Option<ReceiptStagingReservation>, String> {
        if !retention.retain_configuration {
            return Ok(None);
        }
        let Some(authority) = &self.capture_authority else {
            return Ok(None);
        };
        let journal = authority
            .retention
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        journal
            .reserve_capture_receipt(checkpoint_id)
            .map(Some)
            .map_err(|err| format!("prepare configuration capture receipt: {err}"))
    }

    fn prepare_observed_configuration_receipt(
        &self,
        checkpoint_id: &str,
        capture_root: &str,
        observation: Option<ConfigurationCaptureObservation<'_>>,
        reservation: Option<ReceiptStagingReservation>,
    ) -> Result<Option<PreparedConfigurationReceipt>, String> {
        let (Some(authority), Some(observation)) = (&self.capture_authority, observation) else {
            return Ok(None);
        };
        let prepared = authority
            .tokio_handle
            .block_on(observation.prepare_with_reservation(
                checkpoint_id,
                capture_root,
                reservation,
            ))
            .map_err(|err| format!("prepare configuration capture receipt: {err}"))?;
        Ok(Some(prepared))
    }

    /// Exclusively claim `dir` for this capture attempt.
    ///
    /// Rejects duplicate checkpoint IDs before rolling over disks or touching any
    /// published manifest, matching `CheckpointCoordinator::capture_to`.
    fn create_capture_dir(&self, dir: &Path) -> Result<CaptureDirGuard, String> {
        private_file::create_private_dir_all(&self.checkpoints_dir)
            .map_err(|err| format!("create checkpoint store: {err}"))?;
        match private_file::create_private_directory(dir) {
            Ok(()) => Ok(CaptureDirGuard(Some(dir.to_path_buf()))),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                Err("checkpoint identity is already published".into())
            }
            Err(err) => Err(format!("create checkpoint dir {}: {err}", dir.display())),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn capture_live_with_finalize<T>(
        &self,
        worker: &WorkerControlClient,
        attempt: &str,
        dir: &Path,
        memory: Option<&Path>,
        policy: Option<GuestFlush>,
        record_integrity: bool,
        retention: RetentionRequest,
        finalize: impl FnOnce(
            CapturedSnapshotState,
            Option<ConfigurationCaptureObservation<'_>>,
        ) -> Result<T, String>,
    ) -> Result<(T, Option<String>), String> {
        let disk_only = memory.is_none();
        let required = policy.unwrap_or_default().requires_writeback(disk_only);
        // Refuse ineligible or degraded block disks before freezing the guest.
        if !disk_only && let Some(auth) = &self.disk_authority {
            if !auth.unmanaged_disks.is_empty() {
                return Err(format!(
                    "cannot capture full checkpoint: additional block disk(s) {} do not have immutable snapshot providers",
                    auth.unmanaged_disks.join(", ")
                ));
            }
            if !auth.unavailable_disks.is_empty() {
                return Err(format!(
                    "cannot capture full checkpoint: unavailable block disk(s) {} lack host backing",
                    auth.unavailable_disks.join(", ")
                ));
            }
            for ext in &*auth
                .external_disks
                .lock()
                .unwrap_or_else(|e| e.into_inner())
            {
                ext.provider.preflight_independent()?;
            }
        }
        let capture = |freeze: &GuestFreeze| {
            // A memory restore needs a clean cut for every present directory,
            // including when reusing a resident pause or skipping block writeback.
            if !disk_only
                && freeze
                    .active_host_shares
                    .as_ref()
                    .is_some_and(|refs| refs.observation_failed)
            {
                return Err(
                    "cannot capture memory: guest failed to observe active 9P references; \
                     retry or restart the sandbox"
                        .into(),
                );
            }
            if !disk_only && self.workload_control.is_some() && freeze.active_host_shares.is_none()
            {
                return Err(
                    "cannot capture memory without guest 9P active-reference evidence; \
                     retry or restart the sandbox"
                        .into(),
                );
            }
            if !disk_only && self.available_mount_tags().next().is_some() && !freeze.synced {
                return Err(
                    "cannot capture memory: guest failed to sync mounted 9P filesystem(s)".into(),
                );
            }
            let (disk_sizes, worker_state) =
                worker.flush_disks_with_state().map_err(|e| e.to_string())?;
            self.sync_actual_capacity(worker_state.cpus, worker_state.memory_mib);
            // Observe live configuration, script backing, and capacity strictly
            // inside the frozen capture window, before disk rollover and thaw.
            let journal_guard = retention
                .retain_configuration
                .then(|| {
                    self.capture_authority
                        .as_ref()
                        .map(|auth| auth.retention.lock().unwrap_or_else(|e| e.into_inner()))
                })
                .flatten();
            let observation = if let (Some(authority), Some(journal)) =
                (&self.capture_authority, journal_guard.as_deref())
            {
                let capacity = retention.freeze_resources.then(|| FrozenCapacity {
                    cpus: NonZeroU8::new(self.current_vcpus())
                        .map(FrozenAllocation::Observed)
                        .unwrap_or(FrozenAllocation::NotObserved),
                    memory_mib: NonZeroU32::new(self.current_memory_mib())
                        .map(FrozenAllocation::Observed)
                        .unwrap_or(FrozenAllocation::NotObserved),
                });
                let ctx = ConfigurationCaptureContext::new(
                    journal,
                    &authority.db,
                    authority.runtime_script_root.as_ref(),
                    retention.storage.then_some(&authority.storage),
                    retention.block_capacity.then_some(&authority.block_mounts),
                    retention
                        .exec_limits
                        .then_some(authority.exec_limits)
                        .flatten(),
                    retention.freeze_resources,
                );
                Some(
                    authority
                        .tokio_handle
                        .block_on(ctx.observe_with_provider(
                            |id| {
                                authority
                                    .disk_guest_names
                                    .get(id)
                                    .and_then(|guest_name| disk_sizes.get(guest_name).copied())
                            },
                            capacity,
                        ))
                        .map_err(|err| format!("observe configuration capture evidence: {err}"))?,
                )
            } else {
                None
            };
            let hold = memory
                .map(|path| {
                    // The stream owns the hold. A timeout closes it and drops
                    // this unique directory, including any in-progress write.
                    // Only the host may promote a completed worker artifact.
                    let parent = path.parent().ok_or("missing memory staging parent")?;
                    let stage = tempfile::Builder::new()
                        .prefix(".memory-")
                        .tempdir_in(parent)
                        .map_err(|e| format!("stage worker memory: {e}"))?;
                    let staged = stage.path().join(UNKERNEL_CHECKPOINT_MEMORY);
                    let hold = worker.hold_snapshot(&staged, &freeze.active_host_shares)?;
                    fs::rename(&staged, path).map_err(|e| format!("publish worker memory: {e}"))?;
                    Ok::<_, String>(hold)
                })
                .transpose()?;
            let result: Result<CapturedSnapshotState, String> = (|| {
                let bytes = match &hold {
                    Some(hold) => hold.reply["bytes"]
                        .as_u64()
                        .ok_or("missing snapshot length")?,
                    None => 0,
                };
                let hold_disk_sizes: BTreeMap<String, u64> = hold
                    .as_ref()
                    .and_then(|h| h.reply.get("disk_sizes"))
                    .and_then(|v| v.as_object())
                    .map(|map| {
                        map.iter()
                            .filter_map(|(k, v)| v.as_u64().map(|sz| (k.clone(), sz)))
                            .collect()
                    })
                    .unwrap_or_default();
                let mut disks = Vec::new();
                let mut owned_volumes = Vec::new();
                let mut disk_topology = Vec::new();
                let pause_generation = if let Some(auth) = &self.disk_authority {
                    // Require proof from the held worker before rolling over any owned disks.
                    if !disk_only {
                        let external = auth
                            .external_disks
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        for disk in external.iter() {
                            let identity = hold
                                .as_ref()
                                .and_then(|h| h.reply.get("disk_identities"))
                                .and_then(|ids| ids.get(&disk.guest_name));
                            if identity != Some(&json!(disk.provider.worker_identity()))
                                || hold_disk_sizes.get(&disk.guest_name)
                                    != Some(&disk.provider.pinned_capacity()?)
                            {
                                return Err(format!(
                                    "worker file identity or capacity mismatch for managed disk {}",
                                    disk.guest_name
                                ));
                            }
                        }
                    }
                    let generation = if auth.root_guest_name.is_some() {
                        let (root, generation) = Self::rollover_and_stage_root_disk(
                            worker,
                            auth,
                            attempt,
                            dir,
                            record_integrity,
                        )?;
                        disks.push(root);
                        generation
                    } else {
                        auth.generation.fetch_add(1, Ordering::AcqRel) + 1
                    };
                    let (owned, manifests) =
                        Self::capture_owned_volumes(worker, auth, dir, generation)?;
                    owned_volumes = owned;
                    if !disk_only {
                        for volume in &auth.owned_volumes {
                            if let UnkernelOwnedVolumeSource::Disk {
                                guest_name,
                                readonly,
                                ..
                            } = &volume.source
                            {
                                let capacity_bytes = manifests
                                    .iter()
                                    .find(|m| m.device_id == volume.mount_id)
                                    .and_then(|m| m.layers.last().map(|l| l.virtual_size))
                                    .or_else(|| hold_disk_sizes.get(guest_name).copied())
                                    .or_else(|| disk_sizes.get(guest_name).copied())
                                    .filter(|&sz| sz > 0 && sz.is_multiple_of(512))
                                    .ok_or_else(|| {
                                        format!(
                                            "missing valid virtual capacity for owned disk {} ({guest_name})",
                                            volume.mount_id
                                        )
                                    })?;
                                disk_topology.push(UnkernelDiskTopologyEntry {
                                    device_id: volume.mount_id.clone(),
                                    guest_name: guest_name.clone(),
                                    guest_path: volume.mount.guest.clone(),
                                    capacity_bytes,
                                    readonly: *readonly,
                                    lifecycle_owned: true,
                                    fstype: Some("ext4".to_owned()),
                                    mount_flags: BootstrapMountFlags {
                                        readonly: volume.mount.options.readonly,
                                        noexec: volume.mount.options.noexec,
                                        nosuid: volume.mount.options.nosuid,
                                        nodev: volume.mount.options.nodev,
                                    },
                                });
                            }
                        }
                    }
                    disks.extend(manifests);
                    if !disk_only {
                        let mut external_guard = auth
                            .external_disks
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        for ext in external_guard.iter_mut() {
                            let virtual_size = hold_disk_sizes
                                .get(&ext.guest_name)
                                .copied()
                                .filter(|&sz| sz > 0 && sz.is_multiple_of(512))
                                .ok_or_else(|| {
                                    format!(
                                        "worker omitted valid capacity for managed disk {} ({})",
                                        ext.provider.device_id(),
                                        ext.guest_name
                                    )
                                })?;
                            let manifest = ext.provider.seal_independent(
                                dir,
                                generation,
                                virtual_size,
                                record_integrity,
                            )?;
                            disks.push(manifest);
                            disk_topology.push(UnkernelDiskTopologyEntry {
                                device_id: ext.provider.device_id().to_owned(),
                                guest_name: ext.guest_name.clone(),
                                guest_path: ext.guest_path.clone(),
                                capacity_bytes: virtual_size,
                                readonly: ext.provider.readonly(),
                                lifecycle_owned: false,
                                fstype: ext.provider.fstype().map(str::to_owned),
                                mount_flags: ext.mount_flags,
                            });
                        }
                        disk_topology.sort_by(|a, b| a.guest_name.cmp(&b.guest_name));
                    }
                    generation
                } else {
                    1
                };
                Ok(CapturedSnapshotState {
                    freeze_attempt: freeze.gate.as_ref().map(|_| freeze.attempt.clone()),
                    bytes,
                    disks,
                    owned_volumes,
                    disk_topology,
                    pause_generation,
                    available_mounts_synced: freeze.synced,
                })
            })();
            if let Some(hold) = hold {
                hold.finish(result.is_ok())?;
            }
            let captured = result?;
            finalize(captured, observation)
        };

        let paused = self.paused.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(freeze) = paused.as_ref() {
            Self::verify_pause_coverage(freeze, required)?;
            // Only the worker runs during the capture. The resident guest latch
            // and relay gate stay owned by the original pause until resume.
            self.signal_worker_cont()?;
            let result = capture(freeze);
            let recovery_error = self.signal_worker_stop().err();
            return match (result, recovery_error) {
                (Ok(value), recovery_error) => Ok((value, recovery_error)),
                (Err(capture), Some(err)) => Err(format!("{capture}; {err}")),
                (Err(capture), None) => Err(capture),
            };
        }

        let freeze = self.freeze_guest(attempt, required, disk_only)?;
        let result = capture(&freeze);
        let recovery_error = self.thaw_guest(&freeze).err();
        match (result, recovery_error) {
            (Ok(value), recovery_error) => Ok((value, recovery_error)),
            (Err(capture), Some(err)) => Err(format!("{capture}; {err}")),
            (Err(capture), None) => Err(capture),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Drop for CaptureDirGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            let _ = fs::remove_dir_all(dir);
        }
    }
}
