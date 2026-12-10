//! Host control handler for `unkernel` sandboxes.
//!
//! Serves the same `control.sock` protocol (legacy JSON and framed CBOR
//! generations 1 & 2) as `libkrun` via [`super::handler::Handler`]:
//! - Reports exact `unkernel` capabilities (`secrets_update`, `checkpoint_create`).
//! - Delegates live secret updates directly to `SmoltcpNetwork`'s
//!   [`SecretsHandle`](microsandbox_network::secrets::handle::SecretsHandle).
//! - Captures `unkernel` VM memory snapshots over `worker-control.sock` and
//!   publishes `unkernel-checkpoint.json` + `unkernel-memory.bin` outside
//!   `sbx/guest-state/`.
//! - Reports configured memory and CPU state and fails explicitly on live
//!   vCPU/memory hotplug requests.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::num::{NonZeroU8, NonZeroU32};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use microsandbox_db::DbWriteConnection;
use microsandbox_image::checkpoint::{
    CaptureIntent, CheckpointGeometry, CheckpointManifest, CompactLayer, ContentRef,
    LocalObjectStore, MemoryCaptureMode, MemoryExtent, MemoryExtentContent, MemoryManifest,
    ObjectId, ResourceDescriptor, ResourceTreatment, create_qcow2_overlay, layer_capacities,
    materialize_compact_prefix, relocate_qcow2_backing, sparse_file_integrity,
};
use microsandbox_protocol::AGENT_BACKEND_UNKERNEL;
use microsandbox_protocol::control::*;
use microsandbox_protocol::core::{
    WorkloadFreeze, WorkloadFrozen, WorkloadThaw, WorkloadThawMode, WorkloadThawed,
};
use microsandbox_protocol::message::{Message, MessageType};
use microsandbox_protocol::resize::{
    MAX_RETAINED_RESIZES, ResizeObservation, ResizeOperation, ResizeOutcome, ResizeRequest,
    ResizeResponse, ResizeTarget, ResizeTracking,
};
use microsandbox_types::modify::{ResourceConvergenceState, ResourceKind, ResourceResizeStatus};
use microsandbox_types::snapshot::disk::{DiskGenerationManifest, DiskLayerRef};
use microsandbox_types::{
    DiskCompactionDiskResult, DiskCompactionResult, DiskCompactionTarget, ExecLimits,
};

use super::handler::{Handler, Reply, Response};
use crate::backend::{
    UNKERNEL_CHECKPOINT_MANIFEST, UNKERNEL_CHECKPOINT_MEMORY, UnkernelBackend,
    UnkernelCheckpointManifest, UnkernelDiskLayerSpec, UnkernelDiskSpec,
};
use crate::checkpoint::{CachedMemoryRegion, LocalBranchState, LocalMemory};
use crate::retention::{
    ConfigurationCaptureContext, FrozenAllocation, FrozenCapacity, MountedStorageEvidence,
    RetentionJournal,
};
use crate::runner::workload_control::WorkloadControl;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Optional configuration-capture authority for producing SHA-256-bound
/// private configuration receipts alongside `unkernel` checkpoints.
pub(crate) struct UnkernelCaptureAuthority {
    pub(crate) retention: Arc<Mutex<RetentionJournal>>,
    pub(crate) db: DbWriteConnection,
    pub(crate) tokio_handle: tokio::runtime::Handle,
    pub(crate) runtime_script_root: Option<fs::File>,
    pub(crate) storage: MountedStorageEvidence,
    pub(crate) block_mounts: BTreeMap<String, String>,
    pub(crate) disk_paths: BTreeMap<String, PathBuf>,
    pub(crate) exec_limits: Option<ExecLimits>,
}

/// Live disk-chain authority for `unkernel` sandboxes, coordinating disk
/// checkpoints, direct local branches, monotonic root-disk growth, and
/// live multi-layer `qcow2` compaction through `worker-control.sock`.
pub(crate) struct UnkernelDiskAuthority {
    /// Root directory containing all local sandboxes (`<MSB_HOME>/sandboxes`).
    pub(crate) sandboxes_dir: PathBuf,
    /// Name of the source sandbox owning this runtime.
    pub(crate) source_name: String,
    pub(crate) runtime_dir: PathBuf,
    /// Original launch base path of the writable root disk (retained across compaction).
    pub(crate) launch_base: Option<PathBuf>,
    pub(crate) tokio_handle: tokio::runtime::Handle,
    /// Guest block device name (`"wda"` or `"wdb"`) for the writable root/upper disk.
    pub(crate) root_guest_name: Option<String>,
    /// Live disk specs attached to the worker (updated atomically on rollover/compaction/grow).
    pub(crate) disks: Mutex<Vec<UnkernelDiskSpec>>,
    /// `(guest_path, guest_name)` mappings for sandbox-owned data disks.
    pub(crate) owned_mounts: Vec<(String, String)>,
    pub(crate) generation: AtomicU64,
}

#[derive(Default)]
struct ResizeHistory {
    next_generation: u64,
    operations: VecDeque<ResizeOperation>,
    latest_cpu: Option<ResizeOperation>,
    latest_memory: Option<ResizeOperation>,
}

/// Host-only control handler for an `unkernel` sandbox process.
pub(crate) struct UnkernelControlHandler {
    boot_vcpus: u8,
    max_vcpus: u8,
    target_vcpus: AtomicU32,
    boot_memory_mib: u32,
    max_memory_mib: u32,
    target_memory_mib: AtomicU64,
    shared_memory_limit_bytes: Arc<AtomicU64>,
    runtime_boot_id: String,
    resize_history: Mutex<ResizeHistory>,
    checkpoints_dir: PathBuf,
    worker_control_sock: Option<PathBuf>,
    #[cfg_attr(not(unix), allow(dead_code))]
    worker_pid: Arc<AtomicU32>,
    paused: Mutex<bool>,
    capture_authority: Option<UnkernelCaptureAuthority>,
    disk_authority: Option<UnkernelDiskAuthority>,
    workload_control: Option<Arc<WorkloadControl>>,
    branch_resources: Vec<ResourceDescriptor>,
    captured_agent_ready: Mutex<Option<String>>,
    #[cfg(feature = "net")]
    secrets: Option<microsandbox_network::secrets::handle::SecretsHandle>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl UnkernelControlHandler {
    /// Construct a control handler for an `unkernel` sandbox.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        vcpus: u8,
        max_vcpus: u8,
        memory_mib: u32,
        max_memory_mib: u32,
        shared_memory_limit_bytes: Arc<AtomicU64>,
        runtime_boot_id: String,
        checkpoints_dir: PathBuf,
        worker_control_sock: Option<PathBuf>,
        worker_pid: Arc<AtomicU32>,
        capture_authority: Option<UnkernelCaptureAuthority>,
        disk_authority: Option<UnkernelDiskAuthority>,
        workload_control: Option<Arc<WorkloadControl>>,
        branch_resources: Vec<ResourceDescriptor>,
        #[cfg(feature = "net")] secrets: Option<
            microsandbox_network::secrets::handle::SecretsHandle,
        >,
    ) -> Self {
        let effective_max_vcpus = max_vcpus.max(vcpus);
        let effective_max_memory_mib = max_memory_mib.max(memory_mib);
        Self {
            boot_vcpus: vcpus,
            max_vcpus: effective_max_vcpus,
            target_vcpus: AtomicU32::new(u32::from(vcpus)),
            boot_memory_mib: memory_mib,
            max_memory_mib: effective_max_memory_mib,
            target_memory_mib: AtomicU64::new(u64::from(memory_mib)),
            shared_memory_limit_bytes,
            runtime_boot_id,
            resize_history: Mutex::new(ResizeHistory::default()),
            checkpoints_dir,
            worker_control_sock,
            worker_pid,
            paused: Mutex::new(false),
            capture_authority,
            disk_authority,
            workload_control,
            branch_resources,
            captured_agent_ready: Mutex::new(None),
            #[cfg(feature = "net")]
            secrets,
        }
    }

    /// Record the guest's observed `core.ready` JSON payload so full snapshots and
    /// branches include the canonical `guest:agentd` resource descriptor.
    pub(crate) fn set_captured_agent_ready(&self, ready_json: String) {
        let mut guard = self
            .captured_agent_ready
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = Some(ready_json);
    }

    fn captured_resources(&self) -> Vec<ResourceDescriptor> {
        let mut resources = self.branch_resources.clone();
        let ready_json = self
            .captured_agent_ready
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .unwrap_or_else(|| {
                serde_json::to_string(&microsandbox_protocol::core::Ready::default())
                    .unwrap_or_else(|_| "{}".into())
            });
        resources.push(ResourceDescriptor {
            id: "guest:agentd".into(),
            kind: "agent".into(),
            treatment: ResourceTreatment::Serialize,
            binding: BTreeMap::from([("ready".into(), ready_json)]),
        });
        resources
    }

    fn secrets_update_supported(&self) -> bool {
        #[cfg(feature = "net")]
        {
            self.secrets.is_some()
        }
        #[cfg(not(feature = "net"))]
        {
            false
        }
    }

    fn runtime_capabilities(&self) -> RuntimeCapabilities {
        let capture_enabled = self.capture_authority.is_some();
        let disk_ops_enabled = self.worker_control_sock.is_some() && self.disk_authority.is_some();
        RuntimeCapabilities {
            resize_operations: true,
            configuration_capture: capture_enabled,
            configuration_block_capacity: capture_enabled,
            configuration_exec_limits: capture_enabled,
            configuration_freeze_resources: capture_enabled,
            configuration_storage: capture_enabled,
            root_disk_grow: disk_ops_enabled,
            guest_flush_policy: disk_ops_enabled,
            optional_disk_integrity: disk_ops_enabled,
            branch_create: self.worker_control_sock.is_some(),
            branch_memfd: false,
            pause_resume: cfg!(any(unix, windows)),
            disk_compact: disk_ops_enabled,
            disk_compact_owned: disk_ops_enabled,
            cpu_resize: true,
            memory_resize: true,
            secrets_update: self.secrets_update_supported(),
            checkpoint_create: self.worker_control_sock.is_some(),
            disk_checkpoint_create: disk_ops_enabled,
        }
    }

    fn memory_state(&self) -> MemoryState {
        let target = self.target_memory_mib.load(Ordering::Acquire);
        MemoryState {
            boot_mib: u64::from(self.boot_memory_mib),
            target_mib: target,
            current_mib: target,
            max_mib: u64::from(self.max_memory_mib),
        }
    }

    fn cpu_state(&self) -> CpuState {
        let target = self.target_vcpus.load(Ordering::Acquire);
        CpuState {
            possible: u32::from(self.max_vcpus),
            requested_online: target,
            actual_online: target,
            enforced: target,
        }
    }

    fn apply_cpu_target(&self, online: u32) -> Result<CpuState, String> {
        let max = u32::from(self.max_vcpus);
        if online == 0 || online > max {
            return Err(format!(
                "requested online CPUs {online} outside boot capacity 1..={max}"
            ));
        }
        let applied = if let Some(worker_sock) = self.worker_control_sock.as_deref() {
            UnkernelBackend::request_worker_set_cpus(worker_sock, online)
                .map_err(|err| err.to_string())?
        } else {
            online
        };
        self.target_vcpus.store(applied, Ordering::Release);
        Ok(self.cpu_state())
    }

    fn apply_memory_target(&self, total_mib: u64) -> Result<MemoryState, String> {
        let max = u64::from(self.max_memory_mib);
        if total_mib == 0 || total_mib > max {
            return Err(format!(
                "requested memory {total_mib} MiB outside boot capacity 1..={max} MiB"
            ));
        }
        let applied = if let Some(worker_sock) = self.worker_control_sock.as_deref() {
            UnkernelBackend::request_worker_set_memory(worker_sock, total_mib)
                .map_err(|err| err.to_string())?
        } else {
            total_mib
        };
        self.target_memory_mib.store(applied, Ordering::Release);
        self.shared_memory_limit_bytes
            .store(applied.saturating_mul(1024 * 1024), Ordering::Release);
        Ok(self.memory_state())
    }

    fn resize_tracking(&self) -> ResizeTracking {
        ResizeTracking {
            runtime_boot_id: self.runtime_boot_id.clone(),
            max_retained: MAX_RETAINED_RESIZES,
            paired_targets: true,
        }
    }

    fn record_resize_op(&self, target: ResizeTarget) -> ResizeOperation {
        let mut history = self
            .resize_history
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        history.next_generation += 1;
        let generation = history.next_generation;
        let id = format!("uk-resize-{generation}");
        let status = match &target {
            ResizeTarget::Cpus { online } => ResourceResizeStatus {
                resource: ResourceKind::Cpus,
                requested: online.to_string(),
                actual: online.to_string(),
                enforced: online.to_string(),
                state: ResourceConvergenceState::Applied,
            },
            ResizeTarget::Memory { total_mib } => ResourceResizeStatus {
                resource: ResourceKind::Memory,
                requested: format!("{total_mib}MiB"),
                actual: format!("{total_mib}MiB"),
                enforced: format!("{total_mib}MiB"),
                state: ResourceConvergenceState::Applied,
            },
        };
        let op = ResizeOperation {
            id,
            runtime_boot_id: self.runtime_boot_id.clone(),
            generation,
            requested_target: target.clone(),
            accepted_target: target.clone(),
            status,
            outcome: ResizeOutcome::Applied,
            observation: ResizeObservation::Available,
        };
        match target {
            ResizeTarget::Cpus { .. } => history.latest_cpu = Some(op.clone()),
            ResizeTarget::Memory { .. } => history.latest_memory = Some(op.clone()),
        }
        history.operations.push_back(op.clone());
        while history.operations.len() > MAX_RETAINED_RESIZES {
            history.operations.pop_front();
        }
        let mut accepted = op;
        accepted.outcome = ResizeOutcome::Pending;
        accepted.status.state = ResourceConvergenceState::Accepted;
        accepted
    }

    fn capture_configuration_receipt(
        &self,
        checkpoint_id: &str,
        capture_root: &str,
    ) -> Result<Option<ConfigurationCaptureReceipt>, String> {
        let Some(authority) = &self.capture_authority else {
            return Ok(None);
        };

        let journal = authority
            .retention
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let current_vcpus = self
            .target_vcpus
            .load(Ordering::Acquire)
            .min(u32::from(u8::MAX)) as u8;
        let current_memory_mib = self
            .target_memory_mib
            .load(Ordering::Acquire)
            .min(u64::from(u32::MAX)) as u32;
        let capacity = FrozenCapacity {
            cpus: NonZeroU8::new(current_vcpus)
                .map(FrozenAllocation::Observed)
                .unwrap_or(FrozenAllocation::NotObserved),
            memory_mib: NonZeroU32::new(current_memory_mib)
                .map(FrozenAllocation::Observed)
                .unwrap_or(FrozenAllocation::NotObserved),
        };
        let ctx = ConfigurationCaptureContext::new(
            &journal,
            &authority.db,
            authority.runtime_script_root.as_ref(),
            Some(&authority.storage),
            Some(&authority.block_mounts),
            authority.exec_limits,
            true,
        );
        let prepared = authority
            .tokio_handle
            .block_on(async {
                let observation = ctx
                    .observe_with_provider(
                        |id| {
                            authority
                                .disk_paths
                                .get(id)
                                .and_then(|path| fs::metadata(path).ok())
                                .map(|meta| meta.len())
                        },
                        Some(capacity),
                    )
                    .await?;
                observation.prepare(checkpoint_id, capture_root).await
            })
            .map_err(|err| format!("prepare configuration capture receipt: {err}"))?;
        Ok(Some(prepared.publish()))
    }

    fn handle_checkpoint_create(&self, request: CheckpointCreate) -> Response {
        let Some(worker_sock) = &self.worker_control_sock else {
            return Response::error(
                ControlError::rejected(
                    "unsupported_operation",
                    "unkernel worker control socket is unavailable for checkpointing",
                ),
                "unkernel worker control socket is unavailable for checkpointing",
            );
        };

        let checkpoint_id = if request.checkpoint_id.trim().is_empty() {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0);
            format!("uk-{now_ms}")
        } else {
            request.checkpoint_id
        };

        if let Err(msg) = Self::validate_safe_id(&checkpoint_id, "checkpoint id") {
            return Response::error(ControlError::rejected("invalid_request", &msg), msg);
        }

        let dir = self.checkpoints_dir.join(&checkpoint_id);
        if let Err(err) = fs::create_dir_all(&dir) {
            let msg = format!("create checkpoint dir {}: {err}", dir.display());
            return Response::error(ControlError::rejected("checkpoint_failed", &msg), msg);
        }

        let memory_tmp = dir.join(format!(
            "{UNKERNEL_CHECKPOINT_MEMORY}.tmp.{}",
            std::process::id()
        ));
        let stop = matches!(request.intent, CheckpointCaptureIntent::Park);
        let mut paused_guard = self.paused.lock().unwrap_or_else(|e| e.into_inner());
        let was_paused = *paused_guard;
        if was_paused && let Err(err) = self.signal_worker_cont() {
            return Response::error(ControlError::rejected("checkpoint_failed", &err), err);
        }

        let capture_res: Result<(u64, Vec<DiskGenerationManifest>, u64), String> = (|| {
            let _ = UnkernelBackend::request_worker_flush_disks(worker_sock);
            let bytes = UnkernelBackend::request_worker_snapshot(worker_sock, &memory_tmp, stop)
                .map_err(|e| e.to_string())?;
            let mut disks = Vec::new();
            let pause_generation = if let Some(disk_auth) = &self.disk_authority
                && disk_auth.root_guest_name.is_some()
            {
                let (manifest, generation) = Self::rollover_and_stage_root_disk(
                    worker_sock,
                    disk_auth,
                    &checkpoint_id,
                    &dir,
                )?;
                disks.push(manifest);
                generation
            } else {
                1
            };
            Ok((bytes, disks, pause_generation))
        })();

        if was_paused && !stop {
            if let Err(err) = self.signal_worker_stop() {
                tracing::warn!(%err, "failed to re-pause unkernel worker after checkpoint");
                *paused_guard = false;
            }
        } else if stop {
            *paused_guard = false;
        }
        drop(paused_guard);

        let (bytes, disks, pause_generation) = match capture_res {
            Ok(v) => v,
            Err(msg) => {
                let _ = fs::remove_file(&memory_tmp);
                return Response::error(ControlError::rejected("checkpoint_failed", &msg), msg);
            }
        };

        // Publish a canonical content-addressed `CheckpointClosure` (`checkpoint.json` + `objects/`
        // + `layers/`) so `snap create --full`, `snap verify`, `snap export/import`, and `snap restore`
        // all work through the standard Microsandbox checkpoint pipeline.
        let store = match LocalObjectStore::open(&dir) {
            Ok(store) => store,
            Err(err) => {
                let _ = fs::remove_file(&memory_tmp);
                let msg = format!("open checkpoint object store: {err}");
                return Response::error(ControlError::rejected("checkpoint_failed", &msg), msg);
            }
        };
        let memory_bytes = match fs::read(&memory_tmp) {
            Ok(data) => {
                let _ = fs::remove_file(&memory_tmp);
                data
            }
            Err(err) => {
                let _ = fs::remove_file(&memory_tmp);
                let msg = format!("read captured unkernel snapshot: {err}");
                return Response::error(ControlError::rejected("checkpoint_failed", &msg), msg);
            }
        };
        let memory_object_id = match store.put_bytes(&memory_bytes) {
            Ok(id) => id,
            Err(err) => {
                let msg = format!("store unkernel memory snapshot object: {err}");
                return Response::error(ControlError::rejected("checkpoint_failed", &msg), msg);
            }
        };

        let memory_manifest = MemoryManifest {
            schema: "microsandbox.memory/1".into(),
            architecture: std::env::consts::ARCH.into(),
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
        let memory_manifest_id = match memory_manifest
            .to_canonical_bytes()
            .map_err(|e| e.to_string())
            .and_then(|b| store.put_bytes(&b).map_err(|e| e.to_string()))
        {
            Ok(id) => id,
            Err(msg) => {
                return Response::error(ControlError::rejected("checkpoint_failed", &msg), msg);
            }
        };

        let uk_manifest = UnkernelCheckpointManifest {
            backend: AGENT_BACKEND_UNKERNEL.to_owned(),
            version: 1,
            checkpoint_id: checkpoint_id.clone(),
            memory_file: memory_object_id.to_string(),
            memory_bytes: bytes,
            cpus: self.max_vcpus,
            memory_mib: self.max_memory_mib,
        };
        let execution_id = match serde_json::to_vec_pretty(&uk_manifest)
            .map_err(|e| e.to_string())
            .and_then(|b| store.put_bytes(&b).map_err(|e| e.to_string()))
        {
            Ok(id) => id,
            Err(msg) => {
                return Response::error(ControlError::rejected("checkpoint_failed", &msg), msg);
            }
        };

        let mut disk_ids = Vec::with_capacity(disks.len());
        for disk in &disks {
            match disk
                .to_canonical_bytes()
                .map_err(|e| e.to_string())
                .and_then(|b| store.put_bytes(&b).map_err(|e| e.to_string()))
            {
                Ok(id) => disk_ids.push(id),
                Err(msg) => {
                    return Response::error(ControlError::rejected("checkpoint_failed", &msg), msg);
                }
            }
        }

        let intent = match request.intent {
            CheckpointCaptureIntent::FullSnapshot => CaptureIntent::FullSnapshot,
            CheckpointCaptureIntent::Park => CaptureIntent::Park,
            CheckpointCaptureIntent::TransparentTransfer => CaptureIntent::TransparentTransfer,
        };
        let checkpoint_manifest = CheckpointManifest {
            schema: "microsandbox.checkpoint/1".into(),
            checkpoint_id: checkpoint_id.clone(),
            capture_intent: intent,
            architecture: std::env::consts::ARCH.into(),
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
            owned_volumes: Vec::new(),
            devices: Vec::new(),
            resources: self.captured_resources(),
            requires: Vec::new(),
        };
        let checkpoint_bytes = match checkpoint_manifest.to_canonical_bytes() {
            Ok(b) => b,
            Err(err) => {
                let msg = format!("serialize canonical checkpoint manifest: {err}");
                return Response::error(ControlError::rejected("checkpoint_failed", &msg), msg);
            }
        };
        let checkpoint_root = match store.put_bytes(&checkpoint_bytes) {
            Ok(id) => id,
            Err(err) => {
                let msg = format!("store checkpoint root object: {err}");
                return Response::error(ControlError::rejected("checkpoint_failed", &msg), msg);
            }
        };
        let checkpoint_json_path = dir.join("checkpoint.json");
        if let Err(err) = fs::write(&checkpoint_json_path, &checkpoint_bytes) {
            let msg = format!(
                "write checkpoint manifest {}: {err}",
                checkpoint_json_path.display()
            );
            return Response::error(ControlError::rejected("checkpoint_failed", &msg), msg);
        }

        let checkpoint_root_str = checkpoint_root.to_string();
        let configuration = match self
            .capture_configuration_receipt(&checkpoint_id, &format!("full:{checkpoint_root_str}"))
        {
            Ok(receipt) => receipt,
            Err(err) => {
                return Response::error(ControlError::rejected("checkpoint_failed", &err), err);
            }
        };

        let state = CheckpointState {
            configuration,
            checkpoint_id,
            checkpoint_root: checkpoint_root_str,
            path: dir,
            memory_mode: "full".into(),
            memory_logical_bytes: self.target_memory_mib.load(Ordering::Acquire) << 20,
            memory_emitted_bytes: bytes,
        };
        Response {
            json: JsonControlResponse {
                ok: true,
                ..Default::default()
            },
            framed: Reply::Checkpoint(CheckpointResult {
                checkpoint: Some(state),
                recovery_error: None,
            }),
        }
    }

    fn pause_response(paused: bool) -> Response {
        let state = PauseState {
            paused,
            recovery_required: false,
            capture_unavailable: None,
        };
        Response {
            json: JsonControlResponse {
                ok: true,
                ..Default::default()
            },
            framed: Reply::Pause(state),
        }
    }

    #[cfg(unix)]
    fn signal_worker_stop(&self) -> Result<(), String> {
        let pid = self.worker_pid.load(Ordering::Acquire);
        if pid == 0 {
            return Err("unkernel worker is not running".into());
        }
        // SAFETY: `pid` is our direct unkernel worker child process.
        let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGSTOP) };
        if rc != 0 {
            return Err(format!(
                "SIGSTOP unkernel worker {pid} failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    #[cfg(windows)]
    fn signal_worker_stop(&self) -> Result<(), String> {
        let pid = self.worker_pid.load(Ordering::Acquire);
        if pid == 0 {
            return Err("unkernel worker is not running".into());
        }
        windows_suspend_or_resume_process(pid, true)
    }

    #[cfg(not(any(unix, windows)))]
    fn signal_worker_stop(&self) -> Result<(), String> {
        Err("unkernel backend: live VM pause is only supported on Unix and Windows hosts".into())
    }

    #[cfg(unix)]
    fn signal_worker_cont(&self) -> Result<(), String> {
        let pid = self.worker_pid.load(Ordering::Acquire);
        if pid == 0 {
            return Err("unkernel worker is not running".into());
        }
        // SAFETY: `pid` is our direct unkernel worker child process.
        let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGCONT) };
        if rc != 0 {
            return Err(format!(
                "SIGCONT unkernel worker {pid} failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    #[cfg(windows)]
    fn signal_worker_cont(&self) -> Result<(), String> {
        let pid = self.worker_pid.load(Ordering::Acquire);
        if pid == 0 {
            return Err("unkernel worker is not running".into());
        }
        windows_suspend_or_resume_process(pid, false)
    }

    #[cfg(not(any(unix, windows)))]
    fn signal_worker_cont(&self) -> Result<(), String> {
        Err("unkernel backend: live VM resume is only supported on Unix and Windows hosts".into())
    }

    fn handle_pause(&self) -> Response {
        let mut paused = self.paused.lock().unwrap_or_else(|e| e.into_inner());
        if *paused {
            return Self::pause_response(true);
        }
        if let Err(err) = self.signal_worker_stop() {
            return Response::error(ControlError::rejected("pause_failed", &err), err);
        }
        *paused = true;
        Self::pause_response(true)
    }

    fn handle_resume(&self) -> Response {
        let mut paused = self.paused.lock().unwrap_or_else(|e| e.into_inner());
        if !*paused {
            return Self::pause_response(false);
        }
        if let Err(err) = self.signal_worker_cont() {
            return Response::error(ControlError::rejected("resume_failed", &err), err);
        }
        *paused = false;
        Self::pause_response(false)
    }

    fn handle_pause_state(&self) -> Response {
        let paused = *self.paused.lock().unwrap_or_else(|e| e.into_inner());
        Self::pause_response(paused)
    }

    fn effective_layers(spec: &UnkernelDiskSpec) -> Vec<UnkernelDiskLayerSpec> {
        if spec.layers.is_empty() {
            vec![UnkernelDiskLayerSpec {
                path: spec.path.clone(),
                format: spec.format.clone(),
            }]
        } else {
            spec.layers.clone()
        }
    }

    fn validate_safe_id(id: &str, label: &str) -> Result<(), String> {
        if id.trim().is_empty() || id.contains('/') || id.contains('\\') || id.contains("..") {
            return Err(format!("invalid {label}"));
        }
        Ok(())
    }

    /// Flush the guest root filesystem (`syncfs("/")`) through `agentd`'s private
    /// `WorkloadFreeze` / `WorkloadThaw` channel so dirty Linux page-cache writes reach
    /// `kwblk` before the host seals a disk-only snapshot layer.
    fn flush_guest_root(
        &self,
        tokio_handle: &tokio::runtime::Handle,
        attempt_id: &str,
        policy: Option<microsandbox_types::GuestFlush>,
    ) -> Result<(), String> {
        if policy == Some(microsandbox_types::GuestFlush::Skip) {
            return Ok(());
        }
        let Some(workload) = &self.workload_control else {
            return Ok(());
        };
        let required = policy.is_some_and(|p| p.requires_writeback(true));
        let timeout = std::time::Duration::from_secs(15);

        let res: Result<(), String> = tokio_handle.block_on(async {
            let gate = workload.gate();
            let host_input = match tokio::time::timeout(timeout, workload.parked_position()).await {
                Ok(Ok(pos)) => pos,
                Ok(Err(err)) => {
                    gate.release();
                    return Err(format!("park workload input: {err}"));
                }
                Err(_) => {
                    gate.release();
                    return Err("timed out parking workload input".into());
                }
            };

            let freeze_req = WorkloadFreeze {
                external_mount_tags: vec!["path:/".to_string()],
                attempt_id: attempt_id.to_string(),
                host_input,
            };
            let freeze_msg = Message::with_payload(MessageType::WorkloadFreeze, 0, &freeze_req)
                .map_err(|e| e.to_string())?;
            let freeze_reply =
                match tokio::time::timeout(timeout, workload.request(freeze_msg, attempt_id)).await
                {
                    Ok(Ok(msg)) => msg,
                    Ok(Err(err)) => {
                        gate.release();
                        return Err(format!("guest freeze request failed: {err}"));
                    }
                    Err(_) => {
                        gate.release();
                        return Err("guest freeze timed out".into());
                    }
                };
            if freeze_reply.t == MessageType::WorkloadFrozen
                && let Ok(frozen) = freeze_reply.payload::<WorkloadFrozen>()
            {
                let _ = workload.update_credit(frozen.input_credit);
            }

            let thaw_req = WorkloadThaw {
                attempt_id: attempt_id.to_string(),
                mode: WorkloadThawMode::Continue,
            };
            if let Ok(thaw_msg) = Message::with_payload(MessageType::WorkloadThaw, 0, &thaw_req)
                && let Ok(Ok(thaw_reply)) =
                    tokio::time::timeout(timeout, workload.request(thaw_msg, attempt_id)).await
                && thaw_reply.t == MessageType::WorkloadThawed
            {
                let _ = thaw_reply.payload::<WorkloadThawed>();
            }
            gate.release();
            Ok(())
        });

        match res {
            Ok(()) => Ok(()),
            Err(err) if required => Err(err),
            Err(err) => {
                tracing::warn!(%err, "best-effort guest root flush unavailable before unkernel disk snapshot");
                Ok(())
            }
        }
    }

    fn handle_disk_checkpoint_create(&self, request: DiskCheckpointCreate) -> Response {
        let (Some(worker_sock), Some(disk_auth)) =
            (&self.worker_control_sock, &self.disk_authority)
        else {
            return Response::error(
                ControlError::rejected(
                    "unsupported_operation",
                    "disk checkpoints require an active unkernel disk authority",
                ),
                "disk checkpoints require an active unkernel disk authority",
            );
        };

        let checkpoint_id = if request.checkpoint_id.trim().is_empty() {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0);
            format!("uk-disk-{now_ms}")
        } else {
            request.checkpoint_id
        };
        if let Err(msg) = Self::validate_safe_id(&checkpoint_id, "checkpoint id") {
            return Response::error(ControlError::rejected("invalid_request", &msg), msg);
        }

        let Some(root_guest_name) = disk_auth.root_guest_name.as_deref() else {
            return Response::error(
                ControlError::rejected(
                    "disk_checkpoint_unavailable",
                    "no writable root disk attached to unkernel sandbox",
                ),
                "no writable root disk attached to unkernel sandbox",
            );
        };

        let mut disks_guard = disk_auth.disks.lock().unwrap_or_else(|e| e.into_inner());
        let Some(root_idx) = disks_guard
            .iter()
            .position(|d| d.guest_name == root_guest_name && !d.readonly)
        else {
            return Response::error(
                ControlError::rejected(
                    "disk_checkpoint_unavailable",
                    "writable root disk slot not found",
                ),
                "writable root disk slot not found",
            );
        };

        // Ensure host page cache is flushed before sealing the current head layer.
        let paused_guard = self.paused.lock().unwrap_or_else(|e| e.into_inner());
        let was_paused = *paused_guard;
        if was_paused && let Err(err) = self.signal_worker_cont() {
            return Response::error(ControlError::rejected("disk_checkpoint_failed", &err), err);
        }

        // Flush dirty guest ext4 page cache down to kwblk before flushing host fds and sealing.
        if let Err(err) =
            self.flush_guest_root(&disk_auth.tokio_handle, &checkpoint_id, request.guest_flush)
        {
            if was_paused {
                let _ = self.signal_worker_stop();
            }
            return Response::error(ControlError::rejected("guest_flush_required", &err), err);
        }

        let flush_res = UnkernelBackend::request_worker_flush_disks(worker_sock);
        if let Err(err) = flush_res {
            if was_paused {
                let _ = self.signal_worker_stop();
            }
            let msg = err.to_string();
            return Response::error(ControlError::rejected("disk_checkpoint_failed", &msg), msg);
        }

        let dir = self.checkpoints_dir.join(&checkpoint_id);
        if let Err(err) = fs::create_dir_all(&dir) {
            if was_paused {
                let _ = self.signal_worker_stop();
            }
            let msg = format!("create disk checkpoint dir {}: {err}", dir.display());
            return Response::error(ControlError::rejected("disk_checkpoint_failed", &msg), msg);
        }

        let current_layers = Self::effective_layers(&disks_guard[root_idx]);
        let compact_inputs: Vec<CompactLayer> = current_layers
            .iter()
            .map(|l| CompactLayer {
                path: l.path.clone(),
                qcow2: l.format == "qcow2",
            })
            .collect();
        let capacities = match layer_capacities(compact_inputs) {
            Ok(caps) => caps,
            Err(err) => {
                if was_paused {
                    let _ = self.signal_worker_stop();
                }
                let msg = format!("inspect root disk chain capacities: {err}");
                return Response::error(
                    ControlError::rejected("disk_checkpoint_failed", &msg),
                    msg,
                );
            }
        };
        let virtual_size = *capacities.last().unwrap_or(&0);
        let head_layer = current_layers.last().expect("non-empty layer chain");

        // Create a fresh writable qcow2 overlay stacked on top of the sealed head.
        let generation = disk_auth.generation.fetch_add(1, Ordering::AcqRel) + 1;
        let next_head_path = disk_auth
            .runtime_dir
            .join(format!("unkernel-root-gen-{generation}.qcow2"));
        let backing_fmt = if head_layer.format == "qcow2" {
            "qcow2"
        } else {
            "raw"
        };
        if let Err(err) = disk_auth.tokio_handle.block_on(create_qcow2_overlay(
            &next_head_path,
            virtual_size,
            &head_layer.path,
            backing_fmt,
        )) {
            if was_paused {
                let _ = self.signal_worker_stop();
            }
            let msg = format!(
                "create next qcow2 overlay {}: {err}",
                next_head_path.display()
            );
            return Response::error(ControlError::rejected("disk_checkpoint_failed", &msg), msg);
        }

        let mut next_layers = current_layers.clone();
        next_layers.push(UnkernelDiskLayerSpec {
            path: next_head_path.clone(),
            format: "qcow2".into(),
        });
        let next_spec = UnkernelDiskSpec {
            guest_name: root_guest_name.to_owned(),
            path: next_head_path,
            format: "qcow2".into(),
            readonly: false,
            layers: next_layers,
        };

        if let Err(err) =
            UnkernelBackend::request_worker_rebind_disk(worker_sock, root_guest_name, &next_spec)
        {
            let _ = fs::remove_file(&next_spec.path);
            if was_paused {
                let _ = self.signal_worker_stop();
            }
            let msg = err.to_string();
            return Response::error(ControlError::rejected("disk_checkpoint_failed", &msg), msg);
        }
        let persisted_layers: Vec<(PathBuf, String)> = next_spec
            .layers
            .iter()
            .map(|l| (l.path.clone(), l.format.clone()))
            .collect();
        let canonical_device = match root_guest_name {
            "wdb" => "vdb",
            "wda" => "vda",
            other => other,
        };
        let _ = crate::checkpoint::persist_runtime_owned_root_chain(
            &disk_auth.runtime_dir,
            canonical_device,
            disk_auth.launch_base.clone(),
            generation,
            &persisted_layers,
        );
        disks_guard[root_idx] = next_spec;
        drop(disks_guard);

        if was_paused {
            let _ = self.signal_worker_stop();
        }
        drop(paused_guard);

        // Materialize sealed layers under `<checkpoint>/layers/<layer_id>.<format>`
        // (hardlink when on the same filesystem, falling back to fast copy) and
        // build the canonical `DiskGenerationManifest` expected by the SDK snapshot verifier.
        let layers_dir = dir.join("layers");
        if let Err(err) = fs::create_dir_all(&layers_dir) {
            let msg = format!(
                "create disk checkpoint layers dir {}: {err}",
                layers_dir.display()
            );
            return Response::error(ControlError::rejected("disk_checkpoint_failed", &msg), msg);
        }

        let mut layer_refs = Vec::with_capacity(current_layers.len());
        let mut prev_id: Option<String> = None;
        for (idx, layer) in current_layers.iter().enumerate() {
            use sha2::{Digest, Sha256};
            let digest = Sha256::digest(format!("{checkpoint_id}:{generation}:{idx}").as_bytes());
            let layer_id = format!("layer_{}", hex::encode(&digest[..16]));
            let staged_path = layers_dir.join(format!("{layer_id}.{}", layer.format));
            if let Err(link_err) = fs::hard_link(&layer.path, &staged_path)
                && let Err(copy_err) =
                    microsandbox_utils::copy::fast_copy(&layer.path, &staged_path)
            {
                let msg = format!(
                    "stage sealed disk layer {} -> {}: link={link_err}, copy={copy_err}",
                    layer.path.display(),
                    staged_path.display()
                );
                return Response::error(
                    ControlError::rejected("disk_checkpoint_failed", &msg),
                    msg,
                );
            }
            let file_size = fs::metadata(&staged_path).map(|m| m.len()).unwrap_or(0);
            let integrity_root = sparse_file_integrity(&staged_path)
                .ok()
                .map(|digest| digest.root);
            layer_refs.push(DiskLayerRef {
                layer_id: layer_id.clone(),
                format: layer.format.clone(),
                virtual_size: capacities.get(idx).copied().unwrap_or(virtual_size),
                file_size,
                predecessor: prev_id.clone(),
                integrity_root,
            });
            prev_id = Some(layer_id);
        }
        let head_id = prev_id.expect("current_layers is non-empty");
        // Map unkernel guest disk slot (`wda`/`wdb`) onto Microsandbox's canonical
        // snapshot device identity (`vda` for flat root, `vdb` for managed OCI upper).
        let canonical_device_id = match root_guest_name {
            "wdb" => "vdb".to_owned(),
            "wda" => "vda".to_owned(),
            other => other.to_owned(),
        };
        let disk_manifest = DiskGenerationManifest {
            schema: "microsandbox.disk-generation/1".into(),
            volume_id: format!("unkernel-{root_guest_name}"),
            device_id: canonical_device_id,
            generation,
            layers: layer_refs,
            head: head_id,
            pause_generation: generation,
        };

        let manifest_path = dir.join("disk-generation.json");
        if let Err(err) = serde_json::to_vec_pretty(&disk_manifest)
            .map_err(|e| e.to_string())
            .and_then(|bytes| fs::write(&manifest_path, bytes).map_err(|e| e.to_string()))
        {
            let msg = format!("write disk generation manifest: {err}");
            return Response::error(ControlError::rejected("disk_checkpoint_failed", &msg), msg);
        }

        let config_root = match crate::retention::disk_configuration_root(&disk_manifest) {
            Ok(root) => root,
            Err(err) => {
                let msg = format!("compute disk configuration root: {err}");
                return Response::error(
                    ControlError::rejected("disk_checkpoint_failed", &msg),
                    msg,
                );
            }
        };
        let configuration = match self.capture_configuration_receipt(&checkpoint_id, &config_root) {
            Ok(receipt) => receipt,
            Err(err) => {
                return Response::error(
                    ControlError::rejected("disk_checkpoint_failed", &err),
                    err,
                );
            }
        };

        let state = DiskCheckpointState {
            configuration,
            checkpoint_id,
            path: dir,
            disk: disk_manifest,
            owned_volumes: Vec::new(),
        };
        Response {
            json: JsonControlResponse {
                ok: true,
                ..Default::default()
            },
            framed: Reply::DiskCheckpoint(state),
        }
    }

    /// Roll over the active writable root disk onto a fresh qcow2 overlay and stage the sealed
    /// layers into `<dest_dir>/layers/<layer_id>.<format>`, returning the canonical
    /// [`DiskGenerationManifest`].
    ///
    /// Caller must hold `paused_guard` with the worker resumed and flushed before invoking this
    /// when coordinating with a memory capture.
    fn rollover_and_stage_root_disk(
        worker_sock: &std::path::Path,
        disk_auth: &UnkernelDiskAuthority,
        capture_id: &str,
        dest_dir: &std::path::Path,
    ) -> Result<(DiskGenerationManifest, u64), String> {
        let Some(root_guest_name) = disk_auth.root_guest_name.as_deref() else {
            return Err("no writable root disk attached to unkernel sandbox".into());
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
                qcow2: l.format == "qcow2",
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
        let backing_fmt = if head_layer.format == "qcow2" {
            "qcow2"
        } else {
            "raw"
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
            format: "qcow2".into(),
        });
        let next_spec = UnkernelDiskSpec {
            guest_name: root_guest_name.to_owned(),
            path: next_head_path,
            format: "qcow2".into(),
            readonly: false,
            layers: next_layers,
        };

        if let Err(err) =
            UnkernelBackend::request_worker_rebind_disk(worker_sock, root_guest_name, &next_spec)
        {
            let _ = fs::remove_file(&next_spec.path);
            return Err(err.to_string());
        }
        let persisted_layers: Vec<(PathBuf, String)> = next_spec
            .layers
            .iter()
            .map(|l| (l.path.clone(), l.format.clone()))
            .collect();
        let canonical_device = match root_guest_name {
            "wdb" => "vdb",
            "wda" => "vda",
            other => other,
        };
        let _ = crate::checkpoint::persist_runtime_owned_root_chain(
            &disk_auth.runtime_dir,
            canonical_device,
            disk_auth.launch_base.clone(),
            generation,
            &persisted_layers,
        );
        disks_guard[root_idx] = next_spec;
        drop(disks_guard);

        let layers_dir = dest_dir.join("layers");
        fs::create_dir_all(&layers_dir).map_err(|err| {
            format!(
                "create disk checkpoint layers dir {}: {err}",
                layers_dir.display()
            )
        })?;

        let mut layer_refs = Vec::with_capacity(current_layers.len());
        let mut prev_id: Option<String> = None;
        for (idx, layer) in current_layers.iter().enumerate() {
            use sha2::{Digest, Sha256};
            let digest = Sha256::digest(format!("{capture_id}:{generation}:{idx}").as_bytes());
            let layer_id = format!("layer_{}", hex::encode(&digest[..16]));
            let staged_path = layers_dir.join(format!("{layer_id}.{}", layer.format));
            if let Err(link_err) = fs::hard_link(&layer.path, &staged_path)
                && let Err(copy_err) =
                    microsandbox_utils::copy::fast_copy(&layer.path, &staged_path)
            {
                return Err(format!(
                    "stage sealed disk layer {} -> {}: link={link_err}, copy={copy_err}",
                    layer.path.display(),
                    staged_path.display()
                ));
            }
            let file_size = fs::metadata(&staged_path).map(|m| m.len()).unwrap_or(0);
            let integrity_root = sparse_file_integrity(&staged_path)
                .ok()
                .map(|digest| digest.root);
            layer_refs.push(DiskLayerRef {
                layer_id: layer_id.clone(),
                format: layer.format.clone(),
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

    fn handle_branch_create(&self, request: BranchCreate) -> Response {
        let (Some(worker_sock), Some(disk_auth)) =
            (&self.worker_control_sock, &self.disk_authority)
        else {
            return Response::error(
                ControlError::rejected(
                    "unsupported_operation",
                    "unkernel backend: worker control and disk authority are required for branching",
                ),
                "unkernel backend: worker control and disk authority are required for branching",
            );
        };
        if let Err(msg) = Self::validate_safe_id(&request.branch_id, "branch id") {
            return Response::error(ControlError::rejected("invalid_request", &msg), msg);
        }
        if let Err(err) = microsandbox_types::validate_sandbox_name(&request.child_name) {
            let msg = err.to_string();
            return Response::error(ControlError::rejected("invalid_request", &msg), msg);
        }

        // Validate the SDK-reserved child directory and `.branch-reservation` token,
        // matching `CheckpointCoordinator::branch` (`<sandboxes_dir>/<child>/.branch-restore`).
        let source_dir = disk_auth.sandboxes_dir.join(&disk_auth.source_name);
        let child_dir = disk_auth.sandboxes_dir.join(&request.child_name);
        if child_dir == source_dir
            || !fs::symlink_metadata(&child_dir).is_ok_and(|m| m.file_type().is_dir())
        {
            let msg = "branch requires a reserved child directory".to_string();
            return Response::error(ControlError::rejected("branch_failed", &msg), msg);
        }
        let reservation = child_dir.join(".branch-reservation");
        let reservation_ok = fs::symlink_metadata(&reservation)
            .is_ok_and(|m| m.file_type().is_file() && m.len() <= 128)
            && fs::read_to_string(&reservation)
                .map(|contents| contents == request.branch_id)
                .unwrap_or(false);
        if !reservation_ok {
            let msg = "child reservation does not match branch attempt".to_string();
            return Response::error(ControlError::rejected("branch_failed", &msg), msg);
        }
        let destination = child_dir.join(".branch-restore");
        if fs::symlink_metadata(&destination).is_ok() {
            let msg = "child already has a branch handoff".to_string();
            return Response::error(ControlError::rejected("branch_failed", &msg), msg);
        }

        let branches_cache_dir = request.memory_cache_dir.join("branches");
        if let Err(err) =
            microsandbox_utils::private_file::create_private_dir_all(&branches_cache_dir)
        {
            let msg = format!(
                "create branch memory cache dir {}: {err}",
                branches_cache_dir.display()
            );
            return Response::error(ControlError::rejected("branch_failed", &msg), msg);
        }
        #[cfg(unix)]
        let page_size: u64 = {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&branches_cache_dir, fs::Permissions::from_mode(0o700));
            // SAFETY: Standard POSIX sysconf query for native page size.
            let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            if ps > 0 { ps as u64 } else { 4096 }
        };
        #[cfg(not(unix))]
        let page_size: u64 = 4096;

        let staging = child_dir.join(format!(
            ".branch-restore.staging.{}.{}",
            std::process::id(),
            disk_auth.generation.load(Ordering::Acquire)
        ));
        if let Err(err) = fs::create_dir_all(&staging) {
            let msg = format!("create branch staging dir {}: {err}", staging.display());
            return Response::error(ControlError::rejected("branch_failed", &msg), msg);
        }

        let ram_path = branches_cache_dir.join(format!("{}-{page_size}.ram", request.branch_id));
        let ram_tmp = branches_cache_dir.join(format!(
            "{}-{page_size}.ram.tmp.{}",
            request.branch_id,
            std::process::id()
        ));

        let paused_guard = self.paused.lock().unwrap_or_else(|e| e.into_inner());
        let was_paused = *paused_guard;
        if was_paused && let Err(err) = self.signal_worker_cont() {
            let _ = fs::remove_dir_all(&staging);
            return Response::error(ControlError::rejected("branch_failed", &err), err);
        }

        let capture_result: Result<(u64, Vec<DiskGenerationManifest>, u64), String> = (|| {
            UnkernelBackend::request_worker_flush_disks(worker_sock).map_err(|e| e.to_string())?;
            let bytes = UnkernelBackend::request_worker_snapshot(worker_sock, &ram_tmp, false)
                .map_err(|e| e.to_string())?;

            let mut disks = Vec::new();
            let pause_generation = if disk_auth.root_guest_name.is_some() {
                let (disk_manifest, generation) = Self::rollover_and_stage_root_disk(
                    worker_sock,
                    disk_auth,
                    &request.branch_id,
                    &staging,
                )?;
                disks.push(disk_manifest);
                generation
            } else {
                disk_auth.generation.fetch_add(1, Ordering::AcqRel) + 1
            };

            Ok((bytes, disks, pause_generation))
        })();

        if was_paused {
            let _ = self.signal_worker_stop();
        }
        drop(paused_guard);

        let (bytes, disks, pause_generation) = match capture_result {
            Ok(v) => v,
            Err(msg) => {
                let _ = fs::remove_file(&ram_tmp);
                let _ = fs::remove_dir_all(&staging);
                return Response::error(ControlError::rejected("branch_failed", &msg), msg);
            }
        };

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&ram_tmp, fs::Permissions::from_mode(0o400));
        }
        if let Err(err) = fs::rename(&ram_tmp, &ram_path) {
            let _ = fs::remove_file(&ram_tmp);
            let _ = fs::remove_dir_all(&staging);
            let msg = format!("publish branch memory {}: {err}", ram_path.display());
            return Response::error(ControlError::rejected("branch_failed", &msg), msg);
        }

        // Link/copy the encoded unkernel memory snapshot inside `<staging>/unkernel-memory.bin`
        // so `UnkernelBackend::resolve_restore_snapshot` discovers it directly in `restore.closure`.
        let closure_memory = staging.join(UNKERNEL_CHECKPOINT_MEMORY);
        if let Err(link_err) = fs::hard_link(&ram_path, &closure_memory)
            && let Err(copy_err) = microsandbox_utils::copy::fast_copy(&ram_path, &closure_memory)
        {
            let _ = fs::remove_dir_all(&staging);
            let msg = format!(
                "stage unkernel branch memory {} -> {}: link={link_err}, copy={copy_err}",
                ram_path.display(),
                closure_memory.display()
            );
            return Response::error(ControlError::rejected("branch_failed", &msg), msg);
        }

        let manifest = UnkernelCheckpointManifest {
            backend: AGENT_BACKEND_UNKERNEL.to_owned(),
            version: 1,
            checkpoint_id: request.branch_id.clone(),
            memory_file: UNKERNEL_CHECKPOINT_MEMORY.to_owned(),
            memory_bytes: bytes,
            cpus: self.max_vcpus,
            memory_mib: self.max_memory_mib,
        };
        let manifest_bytes = match serde_json::to_vec_pretty(&manifest) {
            Ok(b) => b,
            Err(err) => {
                let _ = fs::remove_dir_all(&staging);
                let msg = format!("serialize unkernel branch manifest: {err}");
                return Response::error(ControlError::rejected("branch_failed", &msg), msg);
            }
        };
        if let Err(err) = fs::write(staging.join(UNKERNEL_CHECKPOINT_MANIFEST), &manifest_bytes) {
            let _ = fs::remove_dir_all(&staging);
            let msg = format!("write unkernel branch manifest: {err}");
            return Response::error(ControlError::rejected("branch_failed", &msg), msg);
        }

        let execution_state = match ObjectId::from_bytes(&manifest_bytes) {
            Ok(id) => id,
            Err(err) => {
                let _ = fs::remove_dir_all(&staging);
                let msg = format!("compute branch execution state digest: {err}");
                return Response::error(ControlError::rejected("branch_failed", &msg), msg);
            }
        };
        let branch_state = LocalBranchState {
            id: request.branch_id,
            architecture: std::env::consts::ARCH.to_string(),
            pause_generation,
            execution_state,
            devices: Vec::new(),
            resources: self.captured_resources(),
            disks,
            owned_volumes: Vec::new(),
            memory: LocalMemory {
                path: ram_path,
                memfd_lease: None,
                regions: vec![CachedMemoryRegion {
                    guest_address: 0,
                    file_offset: 0,
                    length: bytes,
                }],
                generation: pause_generation,
                topology: 1,
            },
            vcpus: self.boot_vcpus,
            max_cpus: self.max_vcpus,
            memory_mib: self.boot_memory_mib,
            max_memory_mib: self.max_memory_mib,
        };
        let branch_json_res = serde_json::to_vec_pretty(&branch_state)
            .map_err(|e| e.to_string())
            .and_then(|json| {
                fs::write(staging.join("branch.json"), json).map_err(|e| e.to_string())
            });
        if let Err(err) = branch_json_res {
            let _ = fs::remove_dir_all(&staging);
            let msg = format!("write branch.json: {err}");
            return Response::error(ControlError::rejected("branch_failed", &msg), msg);
        }

        if let Err(err) = fs::rename(&staging, &destination) {
            let _ = fs::remove_dir_all(&staging);
            let msg = format!("publish branch handoff {}: {err}", destination.display());
            return Response::error(ControlError::rejected("branch_failed", &msg), msg);
        }

        Response {
            json: JsonControlResponse {
                ok: true,
                ..Default::default()
            },
            framed: Reply::Branch(BranchResult { path: destination }),
        }
    }

    fn handle_root_disk_grow(&self, request: RootDiskGrow) -> Response {
        let started = Instant::now();
        let (Some(worker_sock), Some(disk_auth)) =
            (&self.worker_control_sock, &self.disk_authority)
        else {
            return Response::error(
                ControlError::rejected(
                    "unsupported_operation",
                    "root disk growth requires an active unkernel disk authority",
                ),
                "root disk growth requires an active unkernel disk authority",
            );
        };
        let Some(root_guest_name) = disk_auth.root_guest_name.as_deref() else {
            return Response::error(
                ControlError::rejected(
                    "root_disk_grow_unavailable",
                    "no writable root disk attached to unkernel sandbox",
                ),
                "no writable root disk attached to unkernel sandbox",
            );
        };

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
                qcow2: l.format == "qcow2",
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
        if request.size_bytes == current_bytes {
            let total_us = started.elapsed().as_micros() as u64;
            return Response {
                json: JsonControlResponse {
                    ok: true,
                    ..Default::default()
                },
                framed: Reply::RootDisk(RootDiskState {
                    filesystem_bytes: current_bytes,
                    device_bytes: current_bytes,
                    total_us,
                    pause_us: 0,
                    guest_us: 0,
                }),
            };
        }

        let pause_started = Instant::now();
        let paused_guard = self.paused.lock().unwrap_or_else(|e| e.into_inner());
        let was_paused = *paused_guard;
        if was_paused && let Err(err) = self.signal_worker_cont() {
            return Response::error(ControlError::rejected("root_disk_grow_failed", &err), err);
        }
        if let Err(err) = UnkernelBackend::request_worker_flush_disks(worker_sock) {
            if was_paused {
                let _ = self.signal_worker_stop();
            }
            let msg = err.to_string();
            return Response::error(ControlError::rejected("root_disk_grow_failed", &msg), msg);
        }

        let head_layer = current_layers.last().expect("non-empty layer chain");
        let next_spec = if head_layer.format == "raw" {
            let file_res = fs::OpenOptions::new()
                .write(true)
                .open(&head_layer.path)
                .and_then(|f| f.set_len(request.size_bytes));
            if let Err(err) = file_res {
                if was_paused {
                    let _ = self.signal_worker_stop();
                }
                let msg = format!("grow raw root disk {}: {err}", head_layer.path.display());
                return Response::error(ControlError::rejected("root_disk_grow_failed", &msg), msg);
            }
            disks_guard[root_idx].clone()
        } else {
            // For qcow2 heads, stack a larger qcow2 overlay over the existing head so
            // existing clusters stay intact and the virtual device size expands cleanly.
            let generation = disk_auth.generation.fetch_add(1, Ordering::AcqRel) + 1;
            let grown_path = disk_auth
                .runtime_dir
                .join(format!("unkernel-root-grow-{generation}.qcow2"));
            if let Err(err) = disk_auth.tokio_handle.block_on(create_qcow2_overlay(
                &grown_path,
                request.size_bytes,
                &head_layer.path,
                "qcow2",
            )) {
                if was_paused {
                    let _ = self.signal_worker_stop();
                }
                let msg = format!("create grown qcow2 overlay {}: {err}", grown_path.display());
                return Response::error(ControlError::rejected("root_disk_grow_failed", &msg), msg);
            }
            let mut next_layers = current_layers;
            next_layers.push(UnkernelDiskLayerSpec {
                path: grown_path.clone(),
                format: "qcow2".into(),
            });
            UnkernelDiskSpec {
                guest_name: root_guest_name.to_owned(),
                path: grown_path,
                format: "qcow2".into(),
                readonly: false,
                layers: next_layers,
            }
        };

        let rebound_size = match UnkernelBackend::request_worker_rebind_disk(
            worker_sock,
            root_guest_name,
            &next_spec,
        ) {
            Ok(size) => size,
            Err(err) => {
                if was_paused {
                    let _ = self.signal_worker_stop();
                }
                let msg = err.to_string();
                return Response::error(ControlError::rejected("root_disk_grow_failed", &msg), msg);
            }
        };
        let persisted_layers: Vec<(PathBuf, String)> = next_spec
            .layers
            .iter()
            .map(|l| (l.path.clone(), l.format.clone()))
            .collect();
        let canonical_device = match root_guest_name {
            "wdb" => "vdb",
            "wda" => "vda",
            other => other,
        };
        let _ = crate::checkpoint::persist_runtime_owned_root_chain(
            &disk_auth.runtime_dir,
            canonical_device,
            disk_auth.launch_base.clone(),
            disk_auth.generation.load(Ordering::Acquire),
            &persisted_layers,
        );
        disks_guard[root_idx] = next_spec;
        drop(disks_guard);

        if was_paused {
            let _ = self.signal_worker_stop();
        }
        drop(paused_guard);

        let pause_us = pause_started.elapsed().as_micros() as u64;
        let device_bytes = if rebound_size > 0 {
            rebound_size
        } else {
            request.size_bytes
        };
        let total_us = started.elapsed().as_micros() as u64;
        Response {
            json: JsonControlResponse {
                ok: true,
                ..Default::default()
            },
            framed: Reply::RootDisk(RootDiskState {
                filesystem_bytes: device_bytes,
                device_bytes,
                total_us,
                pause_us,
                guest_us: 0,
            }),
        }
    }

    fn handle_disk_compact(&self, request: DiskCompact) -> Response {
        let started = Instant::now();
        let (Some(worker_sock), Some(disk_auth)) =
            (&self.worker_control_sock, &self.disk_authority)
        else {
            return Response::error(
                ControlError::rejected(
                    "unsupported_operation",
                    "disk compaction requires an active unkernel disk authority",
                ),
                "disk compaction requires an active unkernel disk authority",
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
                            "no writable root disk attached to unkernel sandbox",
                        ),
                        "no writable root disk attached to unkernel sandbox",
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
                                "no writable root disk attached to unkernel sandbox",
                            ),
                            "no writable root disk attached to unkernel sandbox",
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

            // Materialize the sealed prefix `[0..selected_layers]` into a single compacted qcow2 base.
            let prefix_inputs: Vec<CompactLayer> = current_layers[..selected_layers]
                .iter()
                .map(|l| CompactLayer {
                    path: l.path.clone(),
                    qcow2: l.format == "qcow2",
                })
                .collect();
            let generation = disk_auth.generation.fetch_add(1, Ordering::AcqRel) + 1;
            let compacted_path = disk_auth
                .runtime_dir
                .join(format!("unkernel-compact-{guest_name}-{generation}.qcow2"));
            let mat = match disk_auth
                .tokio_handle
                .block_on(materialize_compact_prefix(&prefix_inputs, &compacted_path))
            {
                Ok(m) => m,
                Err(err) => {
                    let _ = fs::remove_file(&compacted_path);
                    let msg = format!("materialize compacted prefix for {guest_path}: {err}");
                    return Response::error(
                        ControlError::rejected("disk_compact_failed", &msg),
                        msg,
                    );
                }
            };

            let retained = &current_layers[selected_layers..];
            let first_retained = retained.first().expect("retained includes writable head");

            let pause_started = Instant::now();
            let paused_guard = self.paused.lock().unwrap_or_else(|e| e.into_inner());
            let was_paused = *paused_guard;
            if was_paused && let Err(err) = self.signal_worker_cont() {
                let _ = fs::remove_file(&compacted_path);
                return Response::error(ControlError::rejected("disk_compact_failed", &err), err);
            }
            if let Err(err) = UnkernelBackend::request_worker_flush_disks(worker_sock) {
                let _ = fs::remove_file(&compacted_path);
                if was_paused {
                    let _ = self.signal_worker_stop();
                }
                let msg = err.to_string();
                return Response::error(ControlError::rejected("disk_compact_failed", &msg), msg);
            }

            if first_retained.format == "qcow2"
                && let Err(err) = relocate_qcow2_backing(&first_retained.path, &compacted_path)
            {
                let _ = fs::remove_file(&compacted_path);
                if was_paused {
                    let _ = self.signal_worker_stop();
                }
                let msg = format!(
                    "relocate qcow2 backing for {}: {err}",
                    first_retained.path.display()
                );
                return Response::error(ControlError::rejected("disk_compact_failed", &msg), msg);
            }

            let mut next_layers = Vec::with_capacity(1 + retained.len());
            next_layers.push(UnkernelDiskLayerSpec {
                path: compacted_path.clone(),
                format: "qcow2".into(),
            });
            next_layers.extend(retained.iter().cloned());
            let next_spec = UnkernelDiskSpec {
                guest_name: guest_name.clone(),
                path: next_layers.last().unwrap().path.clone(),
                format: next_layers.last().unwrap().format.clone(),
                readonly: disks_guard[idx].readonly,
                layers: next_layers,
            };

            if let Err(err) =
                UnkernelBackend::request_worker_rebind_disk(worker_sock, &guest_name, &next_spec)
            {
                let _ = fs::remove_file(&compacted_path);
                if was_paused {
                    let _ = self.signal_worker_stop();
                }
                let msg = err.to_string();
                return Response::error(ControlError::rejected("disk_compact_failed", &msg), msg);
            }
            let persisted_layers: Vec<(PathBuf, String)> = next_spec
                .layers
                .iter()
                .map(|l| (l.path.clone(), l.format.clone()))
                .collect();
            let canonical_device = match guest_name.as_str() {
                "wdb" => "vdb",
                "wda" => "vda",
                other => other,
            };
            if disk_auth.root_guest_name.as_deref() == Some(guest_name.as_str()) {
                let _ = crate::checkpoint::persist_runtime_owned_root_chain(
                    &disk_auth.runtime_dir,
                    canonical_device,
                    disk_auth.launch_base.clone(),
                    generation,
                    &persisted_layers,
                );
            }
            disks_guard[idx] = next_spec;

            if was_paused {
                let _ = self.signal_worker_stop();
            }
            drop(paused_guard);
            total_pause_us += pause_started.elapsed().as_micros() as u64;

            total_input += input_layers;
            total_selected += selected_layers;
            total_output += output_layers;
            total_materialized += mat.materialized_bytes;
            results.push(DiskCompactionDiskResult {
                guest_path,
                input_layers,
                selected_layers,
                output_layers,
                materialized_bytes: mat.materialized_bytes,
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
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Handler for UnkernelControlHandler {
    fn handle(&self, request: ControlOperation, generation: u8) -> Response {
        match request {
            ControlOperation::GenerationOne(ControlRequest::Capabilities) => {
                let caps = self.runtime_capabilities();
                let framed = if generation >= 2 {
                    Reply::RuntimeCapabilities(caps)
                } else {
                    Reply::Capabilities(caps.generation_one())
                };
                Response {
                    json: JsonControlResponse {
                        ok: true,
                        capabilities: Some(caps.generation_one()),
                        control_protocols: Some(vec!["json".into(), "cbor".into()]),
                        ..Default::default()
                    },
                    framed,
                }
            }
            ControlOperation::GenerationOne(ControlRequest::MemoryState) => {
                let state = self.memory_state();
                Response {
                    json: JsonControlResponse {
                        ok: true,
                        memory: Some(state),
                        ..Default::default()
                    },
                    framed: Reply::Memory(state),
                }
            }
            ControlOperation::GenerationOne(ControlRequest::CpuState) => {
                let state = self.cpu_state();
                Response {
                    json: JsonControlResponse {
                        ok: true,
                        cpu: Some(state),
                        ..Default::default()
                    },
                    framed: Reply::Cpu(state),
                }
            }
            ControlOperation::GenerationOne(ControlRequest::SecretsUpdate { changes }) => {
                #[cfg(feature = "net")]
                {
                    super::handler::apply_secret_changes(self.secrets.as_ref(), changes)
                }
                #[cfg(not(feature = "net"))]
                {
                    let _ = changes;
                    Response::error(
                        ControlError::rejected(
                            "unsupported_operation",
                            "unkernel backend: secret updates require the net feature",
                        ),
                        "unkernel backend: live secret reconfiguration is unavailable",
                    )
                }
            }
            ControlOperation::CheckpointCreate(request) => self.handle_checkpoint_create(request),
            ControlOperation::DiskCheckpointCreate(request) => {
                self.handle_disk_checkpoint_create(request)
            }
            ControlOperation::BranchCreate(request) => self.handle_branch_create(request),
            ControlOperation::RootDiskGrow(request) => self.handle_root_disk_grow(request),
            ControlOperation::DiskCompact(request) => self.handle_disk_compact(request),
            ControlOperation::Pause(_) => self.handle_pause(),
            ControlOperation::Resume => self.handle_resume(),
            ControlOperation::PauseState => self.handle_pause_state(),
            ControlOperation::GenerationOne(ControlRequest::MemoryTarget { total_mib }) => {
                match self.apply_memory_target(total_mib) {
                    Ok(state) => {
                        let _ = self.record_resize_op(ResizeTarget::Memory { total_mib });
                        Response {
                            json: JsonControlResponse {
                                ok: true,
                                memory: Some(state),
                                ..Default::default()
                            },
                            framed: Reply::Memory(state),
                        }
                    }
                    Err(msg) => {
                        Response::error(ControlError::rejected("invalid_request", &msg), msg)
                    }
                }
            }
            ControlOperation::GenerationOne(ControlRequest::CpuTarget { online }) => {
                match self.apply_cpu_target(online) {
                    Ok(state) => {
                        let _ = self.record_resize_op(ResizeTarget::Cpus { online });
                        Response {
                            json: JsonControlResponse {
                                ok: true,
                                cpu: Some(state),
                                ..Default::default()
                            },
                            framed: Reply::Cpu(state),
                        }
                    }
                    Err(msg) => {
                        Response::error(ControlError::rejected("invalid_request", &msg), msg)
                    }
                }
            }
        }
    }

    fn handle_resize(&self, request: ResizeRequest) -> Result<ResizeResponse, ControlError> {
        let check_boot_id = |boot_id: &str| -> Result<(), ControlError> {
            if boot_id != self.runtime_boot_id {
                return Err(ControlError::rejected(
                    "runtime_incarnation_mismatch",
                    "runtime boot id does not match the active unkernel instance",
                ));
            }
            Ok(())
        };

        let tracking = self.resize_tracking();
        match request {
            ResizeRequest::Hello => Ok(ResizeResponse {
                tracking,
                operations: Vec::new(),
            }),
            ResizeRequest::Apply {
                runtime_boot_id,
                target,
            } => {
                check_boot_id(&runtime_boot_id)?;
                match &target {
                    ResizeTarget::Cpus { online } => self
                        .apply_cpu_target(*online)
                        .map(|_| ())
                        .map_err(|msg| ControlError::rejected("invalid_request", &msg))?,
                    ResizeTarget::Memory { total_mib } => self
                        .apply_memory_target(*total_mib)
                        .map(|_| ())
                        .map_err(|msg| ControlError::rejected("invalid_request", &msg))?,
                }
                let op = self.record_resize_op(target);
                Ok(ResizeResponse {
                    tracking,
                    operations: vec![op],
                })
            }
            ResizeRequest::ApplyPair {
                runtime_boot_id,
                online,
                total_mib,
            } => {
                check_boot_id(&runtime_boot_id)?;
                // Validate both targets before mutating either so ApplyPair is atomic.
                if online == 0 || online > u32::from(self.max_vcpus) {
                    return Err(ControlError::rejected(
                        "invalid_request",
                        format!(
                            "requested online CPUs {online} outside boot capacity 1..={}",
                            self.max_vcpus
                        ),
                    ));
                }
                if total_mib == 0 || total_mib > u64::from(self.max_memory_mib) {
                    return Err(ControlError::rejected(
                        "invalid_request",
                        format!(
                            "requested memory {total_mib} MiB outside boot capacity 1..={} MiB",
                            self.max_memory_mib
                        ),
                    ));
                }
                let applied_cpu = self
                    .apply_cpu_target(online)
                    .map_err(|msg| ControlError::rejected("invalid_request", &msg))?;
                let applied_mem = self
                    .apply_memory_target(total_mib)
                    .map_err(|msg| ControlError::rejected("invalid_request", &msg))?;
                let cpu_op = self.record_resize_op(ResizeTarget::Cpus {
                    online: applied_cpu.actual_online,
                });
                let mem_op = self.record_resize_op(ResizeTarget::Memory {
                    total_mib: applied_mem.current_mib,
                });
                Ok(ResizeResponse {
                    tracking,
                    operations: vec![cpu_op, mem_op],
                })
            }
            ResizeRequest::Read {
                runtime_boot_id,
                id,
            } => {
                check_boot_id(&runtime_boot_id)?;
                let history = self
                    .resize_history
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let op = history
                    .operations
                    .iter()
                    .find(|entry| entry.id == id)
                    .cloned()
                    .ok_or_else(|| {
                        ControlError::rejected("not_found", format!("unknown resize id '{id}'"))
                    })?;
                Ok(ResizeResponse {
                    tracking,
                    operations: vec![op],
                })
            }
            ResizeRequest::Current { runtime_boot_id } => {
                check_boot_id(&runtime_boot_id)?;
                let history = self
                    .resize_history
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let mut operations = Vec::new();
                if let Some(op) = &history.latest_cpu {
                    operations.push(op.clone());
                }
                if let Some(op) = &history.latest_memory {
                    operations.push(op.clone());
                }
                Ok(ResizeResponse {
                    tracking,
                    operations,
                })
            }
        }
    }

    fn handle_json(&self, value: serde_json::Value) -> Vec<u8> {
        // Advertise the full `RuntimeCapabilities` inventory alongside
        // `control_protocols: ["json", "cbor"]` on JSON discovery so
        // `ControlConnection::establish` unlocks framed CBOR gen-2 operations
        // (live snapshots, checkpoints, branches, pause/resume, compaction, resize).
        if value.get("op").and_then(serde_json::Value::as_str) == Some("capabilities") {
            let payload = serde_json::json!({
                "ok": true,
                "capabilities": self.runtime_capabilities(),
                "control_protocols": ["json", "cbor"],
            });
            let mut bytes = serde_json::to_vec(&payload).unwrap_or_default();
            bytes.push(b'\n');
            return bytes;
        }

        if matches!(
            value.get("op").and_then(serde_json::Value::as_str),
            Some("branch_create" | "branch_create_memfd")
        ) {
            let payload = match serde_json::from_value::<BranchCreate>(value) {
                Ok(request) => match self.handle_branch_create(request).framed {
                    Reply::Branch(res) => serde_json::json!({
                        "ok": true,
                        "branch": res.path,
                    }),
                    Reply::Error(err) => serde_json::json!({
                        "ok": false,
                        "error": err.message,
                    }),
                    _ => serde_json::json!({
                        "ok": false,
                        "error": "unexpected branch control reply",
                    }),
                },
                Err(err) => serde_json::json!({
                    "ok": false,
                    "error": format!("invalid branch request: {err}"),
                }),
            };
            let mut bytes = serde_json::to_vec(&payload).unwrap_or_default();
            bytes.push(b'\n');
            return bytes;
        }

        let response = match serde_json::from_value(value) {
            Ok(request) => {
                self.handle(ControlOperation::GenerationOne(request), 1)
                    .json
            }
            Err(_) => JsonControlResponse {
                ok: false,
                error: Some("invalid control request".into()),
                ..Default::default()
            },
        };
        let mut bytes = serde_json::to_vec(&response).unwrap_or_default();
        bytes.push(b'\n');
        bytes
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

#[cfg(windows)]
fn windows_suspend_or_resume_process(pid: u32, suspend: bool) -> Result<(), String> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SUSPEND_RESUME};

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtSuspendProcess(process_handle: HANDLE) -> i32;
        fn NtResumeProcess(process_handle: HANDLE) -> i32;
    }

    // SAFETY: `pid` is our direct unkernel worker child process; the returned handle is
    // checked for null and closed before returning.
    let handle = unsafe { OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid) };
    if handle.is_null() {
        return Err(format!(
            "OpenProcess(PROCESS_SUSPEND_RESUME, {pid}) failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    // SAFETY: `handle` is a valid process handle opened with `PROCESS_SUSPEND_RESUME`.
    let status = unsafe {
        if suspend {
            NtSuspendProcess(handle)
        } else {
            NtResumeProcess(handle)
        }
    };
    // SAFETY: `handle` was returned by `OpenProcess` and is not used after this call.
    unsafe {
        CloseHandle(handle);
    }

    if status < 0 {
        let op = if suspend {
            "NtSuspendProcess"
        } else {
            "NtResumeProcess"
        };
        return Err(format!(
            "{op} unkernel worker {pid} failed with NTSTATUS 0x{:08x}",
            status as u32
        ));
    }
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(all(test, unix))]
mod tests {
    use std::process::Command;

    use super::*;

    #[test]
    fn pause_and_resume_toggle_worker_state_idempotently() {
        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let dir = tempfile::tempdir().unwrap();
        let pid = Arc::new(AtomicU32::new(child.id()));
        let handler = UnkernelControlHandler::new(
            2,
            4,
            256,
            512,
            Arc::new(AtomicU64::new(256 << 20)),
            "boot-test-1".into(),
            dir.path().to_path_buf(),
            None,
            pid,
            None,
            None,
            None,
            Vec::new(),
            #[cfg(feature = "net")]
            None,
        );

        assert!(handler.runtime_capabilities().pause_resume);

        // Initial state: running.
        match handler.handle(ControlOperation::PauseState, 2).framed {
            Reply::Pause(state) => assert!(!state.paused),
            _ => panic!("expected PauseState reply"),
        }

        // Pause twice (idempotent).
        for _ in 0..2 {
            match handler
                .handle(ControlOperation::Pause(Pause { guest_flush: None }), 2)
                .framed
            {
                Reply::Pause(state) => assert!(state.paused),
                _ => panic!("expected Pause reply"),
            }
        }

        // Resume twice (idempotent).
        for _ in 0..2 {
            match handler.handle(ControlOperation::Resume, 2).framed {
                Reply::Pause(state) => assert!(!state.paused),
                _ => panic!("expected Resume reply"),
            }
        }

        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn disk_checkpoint_grow_compact_and_branch_work_over_worker_control_ipc() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sandboxes_dir = dir.path().join("sandboxes");
        let runtime_dir = sandboxes_dir.join("parent-sbx").join("runtime");
        let checkpoints_dir = sandboxes_dir.join("parent-sbx").join("checkpoints");
        let branch_cache_dir = dir.path().join("branch-cache");
        let child_dir = sandboxes_dir.join("child-sbx");
        fs::create_dir_all(&runtime_dir).unwrap();
        fs::create_dir_all(&checkpoints_dir).unwrap();
        fs::create_dir_all(&branch_cache_dir).unwrap();
        fs::create_dir_all(&child_dir).unwrap();
        fs::write(child_dir.join(".branch-reservation"), "branch-1").unwrap();

        // Create a 128 KiB raw base root disk.
        let base_raw = runtime_dir.join("root.raw");
        fs::write(&base_raw, vec![0x42u8; 131_072]).unwrap();

        // Spawn a mock worker-control.sock handling flush_disks, rebind_disk, and snapshot.
        let sock_path = dir.path().join("worker-control.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let stop_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let server_stop = Arc::clone(&stop_flag);
        let server_thread = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if server_stop.load(Ordering::Acquire) {
                    break;
                }
                let Ok(stream) = stream else { break };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    continue;
                }
                let req: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
                let resp = match req.get("op").and_then(|v| v.as_str()) {
                    Some("flush_disks") => serde_json::json!({ "ok": true, "count": 1 }),
                    Some("rebind_disk") => {
                        let path = req["spec"]["path"].as_str().unwrap();
                        let size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
                        serde_json::json!({ "ok": true, "size": size })
                    }
                    Some("snapshot") => {
                        let out = req["path"].as_str().unwrap();
                        fs::write(out, b"MOCK_UNKERNEL_SNAPSHOT").unwrap();
                        serde_json::json!({ "ok": true, "bytes": 22 })
                    }
                    _ => serde_json::json!({ "ok": false, "error": "unknown" }),
                };
                let mut w = stream;
                let _ = writeln!(w, "{resp}");
            }
        });

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let disk_authority = UnkernelDiskAuthority {
            sandboxes_dir: sandboxes_dir.clone(),
            source_name: "parent-sbx".into(),
            runtime_dir: runtime_dir.clone(),
            launch_base: Some(base_raw.clone()),
            tokio_handle: rt.handle().clone(),
            root_guest_name: Some("wda".into()),
            disks: Mutex::new(vec![UnkernelDiskSpec {
                guest_name: "wda".into(),
                path: base_raw.clone(),
                format: "raw".into(),
                readonly: false,
                layers: vec![UnkernelDiskLayerSpec {
                    path: base_raw,
                    format: "raw".into(),
                }],
            }]),
            owned_mounts: Vec::new(),
            generation: AtomicU64::new(0),
        };

        let handler = UnkernelControlHandler::new(
            2,
            2,
            256,
            256,
            Arc::new(AtomicU64::new(256 << 20)),
            "boot-test-2".into(),
            checkpoints_dir,
            Some(sock_path.clone()),
            Arc::new(AtomicU32::new(std::process::id())),
            None,
            Some(disk_authority),
            None,
            Vec::new(),
            #[cfg(feature = "net")]
            None,
        );

        let caps = handler.runtime_capabilities();
        assert!(caps.disk_checkpoint_create);
        assert!(caps.branch_create);
        assert!(caps.root_disk_grow);
        assert!(caps.disk_compact);
        assert!(caps.disk_compact_owned);
        assert!(caps.guest_flush_policy);

        // 1. Two disk checkpoints -> creates a 3-layer chain (raw -> qcow2 -> qcow2).
        for id in ["disk-cp-1", "disk-cp-2"] {
            match handler
                .handle(
                    ControlOperation::DiskCheckpointCreate(DiskCheckpointCreate {
                        retain_configuration: None,
                        retain_configuration_block_capacity: None,
                        retain_configuration_exec_limits: None,
                        retain_configuration_freeze_resources: None,
                        retain_configuration_storage: None,
                        guest_flush: None,
                        checkpoint_id: id.into(),
                    }),
                    2,
                )
                .framed
            {
                Reply::DiskCheckpoint(state) => {
                    assert_eq!(state.checkpoint_id, id);
                    assert!(state.path.join("disk-generation.json").is_file());
                }
                Reply::Error(err) => panic!("disk checkpoint {id} failed: {err:?}"),
                _ => panic!("unexpected reply"),
            }
        }

        // 2. Grow root disk from 128 KiB to 256 KiB (adds a 4th qcow2 overlay).
        match handler
            .handle(
                ControlOperation::RootDiskGrow(RootDiskGrow {
                    size_bytes: 262_144,
                }),
                2,
            )
            .framed
        {
            Reply::RootDisk(state) => assert!(state.device_bytes > 0),
            Reply::Error(err) => panic!("root disk grow failed: {err:?}"),
            _ => panic!("unexpected reply"),
        }

        // 3. Dry-run compaction reports 4 input layers -> 2 output layers (3 sealed -> 1).
        match handler
            .handle(
                ControlOperation::DiskCompact(DiskCompact {
                    target: DiskCompactionTarget::Root,
                    layers: None,
                    dry_run: true,
                }),
                2,
            )
            .framed
        {
            Reply::DiskCompact(res) => {
                assert!(res.dry_run);
                assert_eq!(res.input_layers, 4);
                assert_eq!(res.selected_layers, 3);
                assert_eq!(res.output_layers, 2);
            }
            Reply::Error(err) => panic!("dry-run compact failed: {err:?}"),
            _ => panic!("unexpected reply"),
        }

        // 4. Live compaction merges the 3 sealed layers into 1 compacted qcow2 + writable head.
        match handler
            .handle(
                ControlOperation::DiskCompact(DiskCompact {
                    target: DiskCompactionTarget::Root,
                    layers: None,
                    dry_run: false,
                }),
                2,
            )
            .framed
        {
            Reply::DiskCompact(res) => {
                assert!(!res.dry_run);
                assert_eq!(res.input_layers, 4);
                assert_eq!(res.selected_layers, 3);
                assert_eq!(res.output_layers, 2);
                assert!(res.materialized_bytes > 0);
            }
            Reply::Error(err) => panic!("live compact failed: {err:?}"),
            _ => panic!("unexpected reply"),
        }

        // 5. Direct local branch stages canonical `.branch-restore` (`branch.json`, sealed layers,
        //    `unkernel-checkpoint.json`, `unkernel-memory.bin`) matching `LocalBranchState::open`.
        match handler
            .handle(
                ControlOperation::BranchCreate(BranchCreate {
                    guest_flush: None,
                    record_integrity: false,
                    branch_id: "branch-1".into(),
                    child_name: "child-sbx".into(),
                    memory_cache_dir: branch_cache_dir.clone(),
                }),
                2,
            )
            .framed
        {
            Reply::Branch(res) => {
                assert_eq!(res.path, child_dir.join(".branch-restore"));
                assert!(res.path.join(UNKERNEL_CHECKPOINT_MANIFEST).is_file());
                assert!(res.path.join(UNKERNEL_CHECKPOINT_MEMORY).is_file());
                let state = LocalBranchState::open(&res.path).expect("open LocalBranchState");
                assert_eq!(state.id, "branch-1");
                assert_eq!(state.disks.len(), 1);
                assert_eq!(state.disks[0].device_id, "vda");
                let _pinned = state.memory.pin().expect("pin branch memory");
            }
            Reply::Error(err) => panic!("branch create failed: {err:?}"),
            _ => panic!("unexpected reply"),
        }

        stop_flag.store(true, Ordering::Release);
        let _ = std::os::unix::net::UnixStream::connect(&sock_path);
        let _ = server_thread.join();
    }

    #[test]
    fn soft_live_cpu_and_memory_scaling_tracks_operations_and_updates_metrics_limit() {
        let dir = tempfile::tempdir().unwrap();
        let shared_limit = Arc::new(AtomicU64::new(256 << 20));
        let handler = UnkernelControlHandler::new(
            2,
            4,
            256,
            1024,
            Arc::clone(&shared_limit),
            "boot-resize-1".into(),
            dir.path().to_path_buf(),
            None,
            Arc::new(AtomicU32::new(std::process::id())),
            None,
            None,
            None,
            Vec::new(),
            #[cfg(feature = "net")]
            None,
        );

        let caps = handler.runtime_capabilities();
        assert!(caps.resize_operations);
        assert!(caps.cpu_resize);
        assert!(caps.memory_resize);

        // Hello discovers runtime_boot_id and paired_targets.
        let hello = handler.handle_resize(ResizeRequest::Hello).unwrap();
        assert_eq!(hello.tracking.runtime_boot_id, "boot-resize-1");
        assert!(hello.tracking.paired_targets);
        assert!(hello.operations.is_empty());

        // ApplyPair updates both CPU and memory targets atomically and updates metrics limit.
        let paired = handler
            .handle_resize(ResizeRequest::ApplyPair {
                runtime_boot_id: "boot-resize-1".into(),
                online: 4,
                total_mib: 768,
            })
            .unwrap();
        assert_eq!(paired.operations.len(), 2);
        assert_eq!(shared_limit.load(Ordering::Acquire), 768 << 20);
        assert_eq!(handler.cpu_state().actual_online, 4);
        assert_eq!(handler.memory_state().current_mib, 768);

        // Out-of-range targets reject atomically without mutating state.
        assert!(
            handler
                .handle_resize(ResizeRequest::ApplyPair {
                    runtime_boot_id: "boot-resize-1".into(),
                    online: 2,
                    total_mib: 2048,
                })
                .is_err()
        );
        assert_eq!(handler.cpu_state().actual_online, 4);
        assert_eq!(handler.memory_state().current_mib, 768);

        // Read & Current retrieve retained operations.
        let read = handler
            .handle_resize(ResizeRequest::Read {
                runtime_boot_id: "boot-resize-1".into(),
                id: paired.operations[0].id.clone(),
            })
            .unwrap();
        assert_eq!(read.operations.len(), 1);
        let current = handler
            .handle_resize(ResizeRequest::Current {
                runtime_boot_id: "boot-resize-1".into(),
            })
            .unwrap();
        assert_eq!(current.operations.len(), 2);
    }
}
