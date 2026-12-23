//! Live disk rollover, owned-volume capture, root-disk growth, and compaction for `unkernel`.

use std::fs;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use microsandbox_agent_client::OptimizedAgentClient as AgentClient;
use microsandbox_filesystem::OwnedDirectorySnapshot;
use microsandbox_image::checkpoint::{
    CompactLayer, create_qcow2_overlay, layer_capacities, sparse_file_integrity,
};
use microsandbox_image::snapshot::{OwnedDirectoryPayload, OwnedVolumeCapture, OwnedVolumeData};
use microsandbox_protocol::control::{
    ControlError, DiskCompact, JsonControlResponse, RootDiskGrow, RootDiskState,
};
use microsandbox_protocol::core::{
    CoreError, RootDiskGrow as GuestRootDiskGrow, RootDiskState as GuestRootDiskState,
};
use microsandbox_protocol::message::MessageType;
use microsandbox_types::snapshot::disk::{DiskGenerationManifest, DiskLayerRef};
use microsandbox_types::{DiskCompactionDiskResult, DiskCompactionResult, DiskCompactionTarget};
use microsandbox_utils::copy::fast_copy;
use microsandbox_utils::private_file;
use sha2::{Digest, Sha256};
use tokio::time;

use super::handler::{UnkernelControlHandler, UnkernelDiskAuthority, UnkernelOwnedVolumeSource};
use crate::backend::{
    UnkernelDiskFormat, UnkernelDiskLayerSpec, UnkernelDiskSpec, WorkerControlClient,
};
use crate::checkpoint::{
    RootDiskFormat, RootDiskRolloverError, WorkerCompaction, persist_runtime_owned_root_chain,
    prepare_owned_disk_capture,
};
use crate::runner::control::handler::{Reply, Response};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Re-suspends a paused worker process when a temporarily resumed operation exits.
struct PauseRestoreGuard<'a> {
    handler: &'a UnkernelControlHandler,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl UnkernelControlHandler {
    pub(super) fn effective_layers(spec: &UnkernelDiskSpec) -> Vec<UnkernelDiskLayerSpec> {
        if spec.layers.is_empty() {
            vec![UnkernelDiskLayerSpec {
                path: spec.path.clone(),
                format: spec.format,
            }]
        } else {
            spec.layers.clone()
        }
    }

    /// No guest I/O is admitted to the replacement until the journal is durable.
    /// Losing the stream after an uncertain rename fences the worker for recovery.
    pub(super) fn publish_disk(
        worker: &WorkerControlClient,
        slot: &mut UnkernelDiskSpec,
        spec: &UnkernelDiskSpec,
        new_head: bool,
        publish: impl FnOnce() -> Result<(), RootDiskRolloverError>,
    ) -> Result<u64, String> {
        let discard = || {
            if new_head && let Err(error) = fs::remove_file(&spec.path) {
                tracing::warn!(%error, "remove unpublished wasm disk head");
            }
        };
        let hold = worker
            .stage_disk(&spec.guest_name, spec)
            .inspect_err(|_| discard())?;
        let size = hold.reply["size"].as_u64().unwrap_or_default();
        if let Err(error) = publish() {
            if !error.keep_paused {
                let rollback = hold.finish(false);
                discard();
                rollback.map_err(|err| format!("{error}; rollback failed: {err}"))?;
            }
            return Err(format!("publish {} disk chain: {error}", spec.guest_name));
        }
        // A lost final acknowledgement must not make the next operation start
        // from the old head after its replacement is already durable.
        *slot = spec.clone();
        hold.finish(true)?;
        Ok(size)
    }

    pub(super) fn publish_root(
        worker: &WorkerControlClient,
        authority: &UnkernelDiskAuthority,
        slot: &mut UnkernelDiskSpec,
        spec: &UnkernelDiskSpec,
        generation: u64,
        new_head: bool,
    ) -> Result<u64, String> {
        let layers = Self::effective_layers(spec)
            .into_iter()
            .map(|layer| {
                let format = match layer.format {
                    UnkernelDiskFormat::Raw => RootDiskFormat::Raw,
                    UnkernelDiskFormat::Qcow2 => RootDiskFormat::Qcow2,
                    other => {
                        return Err(format!(
                            "unsupported root disk layer format '{}' for {}",
                            other,
                            layer.path.display()
                        ));
                    }
                };
                Ok((layer.path, format))
            })
            .collect::<Result<Vec<_>, String>>()?;
        let device = match spec.guest_name.as_str() {
            "wdb" => "vdb",
            "wda" => "vda",
            other => other,
        };
        Self::publish_disk(worker, slot, spec, new_head, || {
            persist_runtime_owned_root_chain(
                &authority.runtime_dir,
                device,
                authority.launch_base.clone(),
                generation,
                &layers,
            )
        })
    }

    /// Roll over the active writable root disk onto a fresh qcow2 overlay and stage the sealed
    /// layers into `<dest_dir>/layers/<layer_id>.<format>`, returning the canonical
    /// [`DiskGenerationManifest`].
    ///
    /// Caller must hold `paused_guard` with the worker resumed and flushed before invoking this
    /// when coordinating with a memory capture.
    pub(super) fn rollover_and_stage_root_disk(
        worker: &WorkerControlClient,
        disk_auth: &UnkernelDiskAuthority,
        capture_id: &str,
        dest_dir: &Path,
        record_integrity: bool,
    ) -> Result<(DiskGenerationManifest, u64), String> {
        let Some(root_guest_name) = disk_auth.root_guest_name.as_deref() else {
            return Err("no writable root disk attached to wasm sandbox".into());
        };

        let mut disks_guard = disk_auth.disks.lock().unwrap_or_else(|e| e.into_inner());
        let Some(root_idx) = disks_guard
            .iter()
            .position(|d| d.guest_name == root_guest_name && !d.readonly)
        else {
            return Err("writable root disk slot not found".into());
        };

        let current_layers = Self::effective_layers(&disks_guard[root_idx]);
        let compact_inputs: Vec<CompactLayer> = current_layers
            .iter()
            .map(|l| CompactLayer {
                path: l.path.clone(),
                qcow2: l.format == UnkernelDiskFormat::Qcow2,
            })
            .collect();
        let capacities = layer_capacities(compact_inputs)
            .map_err(|err| format!("inspect root disk chain capacities: {err}"))?;
        let virtual_size = *capacities.last().unwrap_or(&0);
        let head_layer = current_layers.last().expect("non-empty layer chain");

        let generation = disk_auth.generation.fetch_add(1, Ordering::AcqRel) + 1;
        let next_head_path = disk_auth
            .runtime_dir
            .join(format!("unkernel-root-gen-{generation}.qcow2"));
        let backing_fmt = if head_layer.format == UnkernelDiskFormat::Qcow2 {
            UnkernelDiskFormat::Qcow2.as_str()
        } else {
            UnkernelDiskFormat::Raw.as_str()
        };
        disk_auth
            .tokio_handle
            .block_on(create_qcow2_overlay(
                &next_head_path,
                virtual_size,
                &head_layer.path,
                backing_fmt,
            ))
            .map_err(|err| {
                format!(
                    "create next qcow2 overlay {}: {err}",
                    next_head_path.display()
                )
            })?;

        let mut next_layers = current_layers.clone();
        next_layers.push(UnkernelDiskLayerSpec {
            path: next_head_path.clone(),
            format: UnkernelDiskFormat::Qcow2,
        });
        let next_spec = UnkernelDiskSpec {
            guest_name: root_guest_name.to_owned(),
            path: next_head_path,
            format: UnkernelDiskFormat::Qcow2,
            readonly: false,
            layers: next_layers,
            unavailable: false,
            size_bytes: None,
            rebindable: true,
        };

        Self::publish_root(
            worker,
            disk_auth,
            &mut disks_guard[root_idx],
            &next_spec,
            generation,
            true,
        )?;
        drop(disks_guard);

        let layers_dir = dest_dir.join("layers");
        private_file::create_private_dir_all(&layers_dir).map_err(|err| {
            format!(
                "create disk checkpoint layers dir {}: {err}",
                layers_dir.display()
            )
        })?;

        let mut layer_refs = Vec::with_capacity(current_layers.len());
        let mut prev_id: Option<String> = None;
        for (idx, layer) in current_layers.iter().enumerate() {
            let digest = Sha256::digest(format!("{capture_id}:{generation}:{idx}").as_bytes());
            let layer_id = format!("layer_{}", hex::encode(&digest[..16]));
            let staged_path = layers_dir.join(format!("{layer_id}.{}", layer.format));
            if let Err(link_err) = fs::hard_link(&layer.path, &staged_path)
                && let Err(copy_err) = fast_copy(&layer.path, &staged_path)
            {
                return Err(format!(
                    "stage sealed disk layer {} -> {}: link={link_err}, copy={copy_err}",
                    layer.path.display(),
                    staged_path.display()
                ));
            }
            let file_size = fs::metadata(&staged_path).map(|m| m.len()).unwrap_or(0);
            let integrity_root = if record_integrity {
                Some(
                    sparse_file_integrity(&staged_path)
                        .map_err(|err| {
                            format!("hash sealed disk layer {}: {err}", staged_path.display())
                        })?
                        .root,
                )
            } else {
                None
            };
            layer_refs.push(DiskLayerRef {
                layer_id: layer_id.clone(),
                format: layer.format.to_string(),
                virtual_size: capacities.get(idx).copied().unwrap_or(virtual_size),
                file_size,
                predecessor: prev_id.clone(),
                integrity_root,
            });
            prev_id = Some(layer_id);
        }
        let head_id = prev_id.expect("current_layers is non-empty");
        let canonical_device_id = match root_guest_name {
            "wdb" => "vdb".to_owned(),
            "wda" => "vda".to_owned(),
            other => other.to_owned(),
        };
        let manifest = DiskGenerationManifest {
            schema: "microsandbox.disk-generation/1".into(),
            volume_id: format!("unkernel-{root_guest_name}"),
            device_id: canonical_device_id,
            generation,
            layers: layer_refs,
            head: head_id,
            pause_generation: generation,
        };
        Ok((manifest, generation))
    }

    /// Capture every registered sandbox-owned volume (directory or block disk) into `dest_dir`.
    ///
    /// - Owned directory volumes are snapshotted via [`OwnedDirectorySnapshot::capture`] into
    ///   `<dest_dir>/owned/<mount_id>`.
    /// - Owned block devices adopt a private head before publishing its journal.
    pub(super) fn capture_owned_volumes(
        worker: &WorkerControlClient,
        disk_auth: &UnkernelDiskAuthority,
        dest_dir: &Path,
        pause_generation: u64,
    ) -> Result<(Vec<OwnedVolumeCapture>, Vec<DiskGenerationManifest>), String> {
        if disk_auth.owned_volumes.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }

        let mut captures = Vec::with_capacity(disk_auth.owned_volumes.len());
        let mut disk_manifests = Vec::new();
        for volume in &disk_auth.owned_volumes {
            let data = match &volume.source {
                UnkernelOwnedVolumeSource::Directory { host_path } => {
                    let owned_root = dest_dir.join("owned");
                    private_file::create_private_dir_all(&owned_root).map_err(|err| {
                        format!(
                            "create owned directory root {}: {err}",
                            owned_root.display()
                        )
                    })?;
                    let target = owned_root.join(&volume.mount_id);
                    let snapshot =
                        OwnedDirectorySnapshot::capture(host_path, &target).map_err(|err| {
                            format!("capture owned directory {}: {err}", volume.mount_id)
                        })?;
                    let descriptor = snapshot.descriptor_bytes().map_err(|err| {
                        format!("serialize owned directory {}: {err}", volume.mount_id)
                    })?;
                    let digest = snapshot.digest().map_err(|err| {
                        format!("digest owned directory {}: {err}", volume.mount_id)
                    })?;
                    let files = snapshot
                        .payloads()
                        .into_iter()
                        .map(|payload| OwnedDirectoryPayload {
                            digest: payload.digest,
                            bytes: payload.bytes,
                        })
                        .collect();
                    OwnedVolumeData::Directory {
                        descriptor: OwnedDirectoryPayload {
                            digest,
                            bytes: descriptor.len() as u64,
                        },
                        files,
                    }
                }
                UnkernelOwnedVolumeSource::Disk {
                    guest_name,
                    source_path,
                    readonly,
                } => {
                    let mut slots = disk_auth.disks.lock().unwrap_or_else(|e| e.into_inner());
                    let slot = slots
                        .iter_mut()
                        .find(|disk| disk.guest_name == *guest_name)
                        .ok_or_else(|| format!("missing owned disk slot {guest_name}"))?;
                    let prepared = prepare_owned_disk_capture(
                        &disk_auth.runtime_dir,
                        &volume.mount_id,
                        source_path,
                        *readonly,
                        &disk_auth.tokio_handle,
                        dest_dir,
                        pause_generation,
                    )?;
                    let head = prepared.layers.last().ok_or("missing owned disk head")?;
                    let head_format = head
                        .format
                        .parse::<UnkernelDiskFormat>()
                        .map_err(|err| err.to_string())?;
                    let layers = prepared
                        .layers
                        .iter()
                        .map(|l| {
                            Ok(UnkernelDiskLayerSpec {
                                path: l.path.clone(),
                                format: l
                                    .format
                                    .parse::<UnkernelDiskFormat>()
                                    .map_err(|err| err.to_string())?,
                            })
                        })
                        .collect::<Result<Vec<_>, String>>()?;
                    let spec = UnkernelDiskSpec {
                        guest_name: guest_name.clone(),
                        path: head.path.clone(),
                        format: head_format,
                        readonly: *readonly,
                        layers,
                        unavailable: false,
                        size_bytes: None,
                        rebindable: true,
                    };
                    Self::publish_disk(worker, slot, &spec, true, || prepared.publish())
                        .map_err(|err| format!("rebind owned disk {}: {err}", volume.mount_id))?;
                    let manifest = prepared.manifest;
                    disk_manifests.push(manifest.clone());
                    OwnedVolumeData::Disk {
                        generation: manifest,
                    }
                }
            };
            captures.push(OwnedVolumeCapture {
                mount_id: volume.mount_id.clone(),
                mount: volume.mount.clone(),
                data,
            });
        }
        Ok((captures, disk_manifests))
    }

    pub(super) fn handle_root_disk_grow(&self, request: RootDiskGrow) -> Response {
        let started = Instant::now();
        let (Some(worker), Some(disk_auth)) = (&self.worker_client, &self.disk_authority) else {
            return Response::error(
                ControlError::rejected(
                    "unsupported_operation",
                    "root disk growth requires an active wasm disk authority",
                ),
                "root disk growth requires an active wasm disk authority",
            );
        };
        let Some(root_guest_name) = disk_auth.root_guest_name.as_deref() else {
            return Response::error(
                ControlError::rejected(
                    "root_disk_grow_unavailable",
                    "no writable root disk attached to wasm sandbox",
                ),
                "no writable root disk attached to wasm sandbox",
            );
        };

        let paused_guard = self.paused.lock().unwrap_or_else(|e| e.into_inner());
        let mut disks_guard = disk_auth.disks.lock().unwrap_or_else(|e| e.into_inner());
        let Some(root_idx) = disks_guard
            .iter()
            .position(|d| d.guest_name == root_guest_name && !d.readonly)
        else {
            return Response::error(
                ControlError::rejected(
                    "root_disk_grow_unavailable",
                    "writable root disk slot not found",
                ),
                "writable root disk slot not found",
            );
        };

        let current_layers = Self::effective_layers(&disks_guard[root_idx]);
        let compact_inputs: Vec<CompactLayer> = current_layers
            .iter()
            .map(|l| CompactLayer {
                path: l.path.clone(),
                qcow2: l.format == UnkernelDiskFormat::Qcow2,
            })
            .collect();
        let capacities = match layer_capacities(compact_inputs) {
            Ok(caps) => caps,
            Err(err) => {
                let msg = format!("inspect root disk capacity: {err}");
                return Response::error(ControlError::rejected("root_disk_grow_failed", &msg), msg);
            }
        };
        let current_bytes = *capacities.last().unwrap_or(&0);
        if request.size_bytes < current_bytes {
            let msg = format!(
                "cannot shrink root disk from {current_bytes} to {} bytes",
                request.size_bytes
            );
            return Response::error(ControlError::rejected("invalid_request", &msg), msg);
        }
        // A previous raw grow can leave the host length ahead of kwblk. Reopen
        // and notify even if the worker already refreshed its cached size.
        if request.size_bytes == current_bytes
            && current_layers
                .last()
                .is_some_and(|l| l.format == UnkernelDiskFormat::Raw)
            && let Err(err) = worker.rebind_disk(root_guest_name, &disks_guard[root_idx])
        {
            let msg = format!("refresh raw root capacity: {err}");
            return Response::error(ControlError::rejected("root_disk_grow_failed", &msg), msg);
        }
        // Gate the guest ext4 superblock and CAP_SYS_RESOURCE before mutating host storage.
        let guest_client = match &disk_auth.agent_sock {
            Some(agent_sock) => {
                let client =
                    match disk_auth
                        .tokio_handle
                        .block_on(AgentClient::connect_with_timeout(
                            agent_sock,
                            Duration::from_secs(15),
                        )) {
                        Ok(client) => client,
                        Err(err) => {
                            let msg = format!("connect guest agent for root disk grow: {err}");
                            return Response::error(
                                ControlError::rejected("root_disk_grow_failed", &msg),
                                msg,
                            );
                        }
                    };
                if let Err(err) = disk_auth
                    .tokio_handle
                    .block_on(Self::guest_root_disk_request(
                        &client,
                        MessageType::RootDiskPrepare,
                        request.size_bytes,
                    ))
                {
                    return Response::error(
                        ControlError::rejected("root_disk_grow_failed", &err),
                        err,
                    );
                }
                Some(client)
            }
            None => None,
        };

        let pause_started = Instant::now();
        let was_paused = paused_guard.is_some();
        if was_paused && let Err(err) = self.signal_worker_cont() {
            return Response::error(ControlError::rejected("root_disk_grow_failed", &err), err);
        }
        let pause_restore = was_paused.then(|| PauseRestoreGuard { handler: self });
        let rebound_size = if request.size_bytes == current_bytes {
            // A previous attempt may have committed the device but not ext4.
            current_bytes
        } else {
            if let Err(err) = worker.resize_preflight(root_guest_name) {
                let msg = err.to_string();
                return Response::error(ControlError::rejected("root_disk_grow_failed", &msg), msg);
            }
            if let Err(err) = worker.flush_disks() {
                let msg = err.to_string();
                return Response::error(ControlError::rejected("root_disk_grow_failed", &msg), msg);
            }

            let head_layer = current_layers.last().expect("non-empty layer chain");
            let next_spec = if head_layer.format == UnkernelDiskFormat::Raw {
                let file_res = fs::OpenOptions::new()
                    .write(true)
                    .open(&head_layer.path)
                    .and_then(|f| f.set_len(request.size_bytes));
                if let Err(err) = file_res {
                    let msg = format!("grow raw root disk {}: {err}", head_layer.path.display());
                    return Response::error(
                        ControlError::rejected("root_disk_grow_failed", &msg),
                        msg,
                    );
                }
                disks_guard[root_idx].clone()
            } else {
                let generation = disk_auth.generation.fetch_add(1, Ordering::AcqRel) + 1;
                let grown_path = disk_auth
                    .runtime_dir
                    .join(format!("unkernel-root-grow-{generation}.qcow2"));
                if let Err(err) = disk_auth.tokio_handle.block_on(create_qcow2_overlay(
                    &grown_path,
                    request.size_bytes,
                    &head_layer.path,
                    UnkernelDiskFormat::Qcow2.as_str(),
                )) {
                    let msg = format!("create grown qcow2 overlay {}: {err}", grown_path.display());
                    return Response::error(
                        ControlError::rejected("root_disk_grow_failed", &msg),
                        msg,
                    );
                }
                let mut next_layers = current_layers.clone();
                next_layers.push(UnkernelDiskLayerSpec {
                    path: grown_path.clone(),
                    format: UnkernelDiskFormat::Qcow2,
                });
                UnkernelDiskSpec {
                    guest_name: root_guest_name.to_owned(),
                    path: grown_path,
                    format: UnkernelDiskFormat::Qcow2,
                    readonly: false,
                    layers: next_layers,
                    unavailable: false,
                    size_bytes: None,
                    rebindable: true,
                }
            };

            match Self::publish_root(
                worker,
                disk_auth,
                &mut disks_guard[root_idx],
                &next_spec,
                disk_auth.generation.load(Ordering::Acquire),
                head_layer.format != UnkernelDiskFormat::Raw,
            ) {
                Ok(size) => size,
                Err(msg) => {
                    return Response::error(
                        ControlError::rejected("root_disk_grow_failed", &msg),
                        msg,
                    );
                }
            }
        };
        drop(disks_guard);
        drop(pause_restore);
        drop(paused_guard);
        let pause_us = pause_started.elapsed().as_micros() as u64;

        let guest_started = Instant::now();
        let (filesystem_bytes, device_bytes) = if let Some(client) = guest_client {
            let state = match disk_auth
                .tokio_handle
                .block_on(Self::guest_root_disk_request(
                    &client,
                    MessageType::RootDiskGrow,
                    request.size_bytes,
                )) {
                Ok(state) => state,
                Err(err) => {
                    let msg = format!(
                        "block device grew; filesystem completion is pending, retry this target: {err}"
                    );
                    return Response::error(
                        ControlError::rejected("root_disk_growth_incomplete", &msg),
                        msg,
                    );
                }
            };
            if state.filesystem_bytes != request.size_bytes
                || state.device_bytes != request.size_bytes
            {
                let msg =
                    "guest did not acknowledge the requested root capacity; retry to finish growth";
                return Response::error(
                    ControlError::rejected("root_disk_growth_incomplete", msg),
                    msg,
                );
            }
            (state.filesystem_bytes, state.device_bytes)
        } else {
            let observed = if rebound_size > 0 {
                rebound_size
            } else {
                request.size_bytes
            };
            (observed, observed)
        };
        let guest_us = guest_started.elapsed().as_micros() as u64;

        Response {
            json: JsonControlResponse {
                ok: true,
                ..Default::default()
            },
            framed: Reply::RootDisk(RootDiskState {
                filesystem_bytes,
                device_bytes,
                total_us: started.elapsed().as_micros() as u64,
                pause_us,
                guest_us,
            }),
        }
    }

    pub(super) fn handle_disk_compact(&self, request: DiskCompact) -> Response {
        let started = Instant::now();
        let (Some(worker), Some(disk_auth)) = (&self.worker_client, &self.disk_authority) else {
            return Response::error(
                ControlError::rejected(
                    "unsupported_operation",
                    "disk compaction requires an active wasm disk authority",
                ),
                "disk compaction requires an active wasm disk authority",
            );
        };

        let layer_limit = match request.layers {
            Some(v) => match usize::try_from(v) {
                Ok(n) if n >= 2 => Some(n),
                _ => {
                    return Response::error(
                        ControlError::rejected(
                            "invalid_request",
                            "compaction layer limit must be at least 2",
                        ),
                        "compaction layer limit must be at least 2",
                    );
                }
            },
            None => None,
        };

        let mut candidates: Vec<(String, String)> = Vec::new();
        match &request.target {
            DiskCompactionTarget::All => {
                if let Some(root) = &disk_auth.root_guest_name {
                    candidates.push(("/".into(), root.clone()));
                }
                candidates.extend(disk_auth.owned_mounts.iter().cloned());
            }
            DiskCompactionTarget::Root => {
                if let Some(root) = &disk_auth.root_guest_name {
                    candidates.push(("/".into(), root.clone()));
                } else {
                    return Response::error(
                        ControlError::rejected(
                            "disk_compact_unavailable",
                            "no writable root disk attached to wasm sandbox",
                        ),
                        "no writable root disk attached to wasm sandbox",
                    );
                }
            }
            DiskCompactionTarget::Disk { guest_path } => {
                if guest_path == "/" {
                    if let Some(root) = &disk_auth.root_guest_name {
                        candidates.push(("/".into(), root.clone()));
                    } else {
                        return Response::error(
                            ControlError::rejected(
                                "disk_compact_unavailable",
                                "no writable root disk attached to wasm sandbox",
                            ),
                            "no writable root disk attached to wasm sandbox",
                        );
                    }
                } else if let Some((_, guest_name)) = disk_auth
                    .owned_mounts
                    .iter()
                    .find(|(path, _)| path == guest_path)
                {
                    candidates.push((guest_path.clone(), guest_name.clone()));
                } else {
                    let msg = format!("no owned disk mounted at {guest_path}");
                    return Response::error(ControlError::rejected("invalid_request", &msg), msg);
                }
            }
        }

        let paused_guard = self.paused.lock().unwrap_or_else(|e| e.into_inner());
        let mut disks_guard = disk_auth.disks.lock().unwrap_or_else(|e| e.into_inner());
        let mut results = Vec::with_capacity(candidates.len());
        let mut total_input = 0usize;
        let mut total_selected = 0usize;
        let mut total_output = 0usize;
        let mut total_materialized = 0u64;
        let mut total_pause_us = 0u64;

        for (guest_path, guest_name) in candidates {
            let disk_started = Instant::now();
            let Some(idx) = disks_guard.iter().position(|d| d.guest_name == guest_name) else {
                continue;
            };
            let current_layers = Self::effective_layers(&disks_guard[idx]);
            let input_layers = current_layers.len();
            let sealed_layers = input_layers.saturating_sub(1);
            let selected_layers = match layer_limit {
                Some(limit) => sealed_layers.min(limit),
                None => sealed_layers,
            };
            let output_layers = if selected_layers < 2 {
                input_layers
            } else {
                1 + (input_layers - selected_layers)
            };

            if selected_layers < 2 || request.dry_run {
                let disk_res = DiskCompactionDiskResult {
                    guest_path,
                    input_layers,
                    selected_layers,
                    output_layers,
                    materialized_bytes: 0,
                    total_us: disk_started.elapsed().as_micros() as u64,
                };
                total_input += input_layers;
                total_selected += selected_layers;
                total_output += output_layers;
                results.push(disk_res);
                continue;
            }

            // The shared plans bind the compacted base under the boundary basename
            // and hardlink the suffix. No snapshot-shared header is ever rewritten.
            let owned_id = if disk_auth.root_guest_name.as_ref() == Some(&guest_name) {
                None
            } else {
                let Some(volume) = disk_auth
                    .owned_volumes
                    .iter()
                    .find(|v| v.mount.guest == guest_path)
                else {
                    let msg = "missing owned disk journal binding";
                    return Response::error(
                        ControlError::rejected("disk_compact_failed", msg),
                        msg,
                    );
                };
                Some(volume.mount_id.as_str())
            };
            let plan = match WorkerCompaction::prepare(
                &disk_auth.runtime_dir,
                owned_id,
                &disk_auth.tokio_handle,
                selected_layers,
            ) {
                Ok(plan) if plan.result().input_layers == input_layers => plan,
                Ok(_) => {
                    let msg = "disk journal disagrees with live worker chain";
                    return Response::error(
                        ControlError::rejected("disk_compact_failed", msg),
                        msg,
                    );
                }
                Err(msg) => {
                    return Response::error(
                        ControlError::rejected("disk_compact_failed", &msg),
                        msg,
                    );
                }
            };
            let materialized_bytes = plan.result().materialized_bytes;
            let Some(layers) = plan.layers() else {
                let msg = "compaction did not produce a replacement chain";
                return Response::error(ControlError::rejected("disk_compact_failed", msg), msg);
            };
            let parsed_layers = match layers
                .into_iter()
                .map(|layer| {
                    Ok(UnkernelDiskLayerSpec {
                        path: layer.path,
                        format: layer
                            .format
                            .parse::<UnkernelDiskFormat>()
                            .map_err(|err| err.to_string())?,
                    })
                })
                .collect::<Result<Vec<_>, String>>()
            {
                Ok(layers) => layers,
                Err(msg) => {
                    return Response::error(
                        ControlError::rejected("disk_compact_failed", &msg),
                        msg,
                    );
                }
            };
            let head = parsed_layers
                .last()
                .expect("compaction retains writable head");
            let next_spec = UnkernelDiskSpec {
                guest_name: guest_name.clone(),
                path: head.path.clone(),
                format: head.format,
                readonly: disks_guard[idx].readonly,
                layers: parsed_layers,
                unavailable: false,
                size_bytes: None,
                rebindable: true,
            };
            let pause_started = Instant::now();
            let was_paused = paused_guard.is_some();
            if was_paused && let Err(err) = self.signal_worker_cont() {
                return Response::error(ControlError::rejected("disk_compact_failed", &err), err);
            }
            let mut cleanup = None;
            let rebound =
                Self::publish_disk(worker, &mut disks_guard[idx], &next_spec, false, || {
                    cleanup = Some(plan.publish()?);
                    Ok(())
                });
            if was_paused && let Err(err) = self.signal_worker_stop() {
                return Response::error(ControlError::rejected("disk_compact_failed", &err), err);
            }
            if let Err(msg) = rebound {
                return Response::error(ControlError::rejected("disk_compact_failed", &msg), msg);
            }
            if let Some(cleanup) = cleanup {
                cleanup();
            }
            total_pause_us += pause_started.elapsed().as_micros() as u64;

            total_input += input_layers;
            total_selected += selected_layers;
            total_output += output_layers;
            total_materialized += materialized_bytes;
            results.push(DiskCompactionDiskResult {
                guest_path,
                input_layers,
                selected_layers,
                output_layers,
                materialized_bytes,
                total_us: disk_started.elapsed().as_micros() as u64,
            });
        }
        drop(disks_guard);

        Response {
            json: JsonControlResponse {
                ok: true,
                ..Default::default()
            },
            framed: Reply::DiskCompact(DiskCompactionResult {
                dry_run: request.dry_run,
                input_layers: total_input,
                selected_layers: total_selected,
                output_layers: total_output,
                materialized_bytes: total_materialized,
                total_us: started.elapsed().as_micros() as u64,
                pause_us: total_pause_us,
                disks: results,
            }),
        }
    }

    async fn guest_root_disk_request(
        client: &AgentClient,
        message_type: MessageType,
        size_bytes: u64,
    ) -> Result<GuestRootDiskState, String> {
        let request = GuestRootDiskGrow { size_bytes };
        let reply = time::timeout(
            Duration::from_secs(120),
            client.request(message_type, &request),
        )
        .await
        .map_err(|_| "guest root growth timed out".to_string())?
        .map_err(|err| err.to_string())?;
        if reply.t == MessageType::CoreError {
            return Err(reply
                .payload::<CoreError>()
                .map(|err| err.message)
                .unwrap_or_else(|_| "guest rejected root disk growth".into()));
        }
        if reply.t != MessageType::RootDiskState {
            return Err(format!("unexpected guest root disk reply {:?}", reply.t));
        }
        reply
            .payload::<GuestRootDiskState>()
            .map_err(|err| format!("decode guest root disk state: {err}"))
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Drop for PauseRestoreGuard<'_> {
    fn drop(&mut self) {
        let _ = self.handler.signal_worker_stop();
    }
}
