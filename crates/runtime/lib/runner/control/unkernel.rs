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
use std::env;
use std::fs;
use std::io;
use std::num::{NonZeroU8, NonZeroU32};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use microsandbox_agent_client::OptimizedAgentClient as AgentClient;
use microsandbox_db::DbWriteConnection;
use microsandbox_filesystem::OwnedDirectorySnapshot;
use microsandbox_image::checkpoint::{
    CaptureIntent, CheckpointGeometry, CheckpointManifest, CompactLayer, ContentRef,
    LocalObjectStore, MemoryCaptureMode, MemoryExtent, MemoryExtentContent, MemoryManifest,
    ObjectId, ResourceDescriptor, ResourceTreatment, create_qcow2_overlay, layer_capacities,
    sparse_file_integrity,
};
use microsandbox_image::snapshot::{
    OwnedDirectoryPayload, OwnedMountSnapshot, OwnedVolumeCapture, OwnedVolumeData,
};
#[cfg(feature = "net")]
use microsandbox_network::secrets::handle::SecretsHandle;
use microsandbox_protocol::AGENT_BACKEND_WASM;
use microsandbox_protocol::bootstrap::{BootstrapDirMount, BootstrapMountFlags};
use microsandbox_protocol::control::*;
use microsandbox_protocol::core::{
    CoreError, Ready, RootDiskGrow as GuestRootDiskGrow, RootDiskState as GuestRootDiskState,
    WorkloadFailureDisposition, WorkloadFreeze, WorkloadFrozen, WorkloadThaw, WorkloadThawMode,
    WorkloadThawed,
};
use microsandbox_protocol::message::{Message, MessageType};
use microsandbox_protocol::resize::{
    MAX_RETAINED_RESIZES, ResizeObservation, ResizeOperation, ResizeOutcome, ResizeRequest,
    ResizeResponse, ResizeTarget, ResizeTracking,
};
use microsandbox_protocol::restore_transport::{ActiveHostShareRefs, FreezeResourceEvidence};
use microsandbox_types::modify::{ResourceConvergenceState, ResourceKind, ResourceResizeStatus};
use microsandbox_types::snapshot::disk::{DiskGenerationManifest, DiskLayerRef};
use microsandbox_types::{
    DiskCompactionDiskResult, DiskCompactionResult, DiskCompactionTarget, ExecLimits,
};
use tokio::runtime::Handle;

use super::handler::{Handler, Reply, Response};
use crate::backend::{
    UNKERNEL_CHECKPOINT_MANIFEST, UNKERNEL_CHECKPOINT_MEMORY, UnkernelBackend,
    UnkernelCheckpointManifest, UnkernelDiskLayerSpec, UnkernelDiskSpec, UnkernelDiskTopologyEntry,
};
use crate::checkpoint::{
    CachedMemoryRegion, LocalBranchState, LocalMemory, RootDiskRolloverError,
    RuntimeOwnedAdditionalDisk, WorkerCompaction,
};
use crate::retention::{
    ConfigurationCaptureContext, ConfigurationCaptureObservation, FrozenAllocation, FrozenCapacity,
    MountedStorageEvidence, PreparedConfigurationReceipt, ReceiptStagingReservation,
    RetentionJournal,
};
use crate::runner::workload_control::{InputGate, WorkloadControl};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Optional configuration-capture authority for producing SHA-256-bound
/// private configuration receipts alongside `unkernel` checkpoints.
pub(crate) struct UnkernelCaptureAuthority {
    pub(crate) retention: Arc<Mutex<RetentionJournal>>,
    pub(crate) db: DbWriteConnection,
    pub(crate) tokio_handle: Handle,
    pub(crate) runtime_script_root: Option<fs::File>,
    pub(crate) storage: MountedStorageEvidence,
    pub(crate) block_mounts: BTreeMap<String, String>,
    pub(crate) disk_guest_names: BTreeMap<String, String>,
    pub(crate) exec_limits: Option<ExecLimits>,
}

/// Backing storage for one sandbox-owned volume captured on checkpoints and branches.
pub(crate) enum UnkernelOwnedVolumeSource {
    /// Owned directory volume backed by a host directory served over 9P.
    Directory { host_path: PathBuf },
    /// Owned block disk volume backed by a `kwblk` device slot.
    Disk {
        /// Guest `kwblk` device name (`"wdc"`, `"wdd"`, ...).
        guest_name: String,
        /// Original host disk path passed at launch (validated by `RuntimeOwnedDisk`).
        source_path: PathBuf,
        /// Whether the disk is mounted read-only.
        readonly: bool,
    },
}

/// Sandbox-owned volume registered for capture during checkpoints and branches.
pub(crate) struct UnkernelOwnedVolume {
    /// Stable mount identity (`microsandbox_types::owned_volume_mount_id(mount.guest())`).
    pub(crate) mount_id: String,
    /// Serializable mount snapshot metadata embedded in checkpoint/branch manifests.
    pub(crate) mount: OwnedMountSnapshot,
    /// Backing storage source.
    pub(crate) source: UnkernelOwnedVolumeSource,
}

/// External managed (`snapshot_owned && !lifecycle_owned`) block disk registered for
/// independent copy capture during full checkpoints and local branches.
pub(crate) struct UnkernelExternalDisk {
    /// Assigned `kwblk` guest device name (`wdc`, `wdd`, ...).
    pub(crate) guest_name: String,
    /// Canonical guest mount path (`/mnt/diskvol`).
    pub(crate) guest_path: String,
    /// Captured guest mount flags (`readonly`, `noexec`, `nosuid`, `nodev`).
    pub(crate) mount_flags: BootstrapMountFlags,
    /// Shared standalone-copy provider retaining the pinned host file handle and identity.
    pub(crate) provider: RuntimeOwnedAdditionalDisk,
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
    /// Host agent relay socket for issuing guest-side online ext4 resize RPCs.
    pub(crate) agent_sock: Option<PathBuf>,
    /// Original launch base path of the writable root disk (retained across compaction).
    pub(crate) launch_base: Option<PathBuf>,
    pub(crate) tokio_handle: Handle,
    /// Guest block device name (`"wda"` or `"wdb"`) for the writable root/upper disk.
    pub(crate) root_guest_name: Option<String>,
    /// Live disk specs attached to the worker (updated atomically on rollover/compaction/grow).
    pub(crate) disks: Mutex<Vec<UnkernelDiskSpec>>,
    /// `(guest_path, guest_name)` mappings for sandbox-owned data disks (for compaction).
    pub(crate) owned_mounts: Vec<(String, String)>,
    /// Sandbox-owned directory and disk volumes captured on checkpoints and branches.
    pub(crate) owned_volumes: Vec<UnkernelOwnedVolume>,
    /// Independent managed block disks (`snapshot_owned && !lifecycle_owned`) captured by copy.
    pub(crate) external_disks: Mutex<Vec<UnkernelExternalDisk>>,
    /// Unmanaged additional disks (arbitrary `--mount-disk` host images or unsupported formats)
    /// that may run normally but must refuse full capture and branch.
    pub(crate) unmanaged_disks: Vec<String>,
    /// Unavailable additional disks restored under `--allow-missing-resources` that must refuse
    /// subsequent full capture and branch.
    pub(crate) unavailable_disks: Vec<String>,
    pub(crate) generation: AtomicU64,
}

#[derive(Default)]
struct ResizeHistory {
    next_generation: u64,
    operations: VecDeque<ResizeOperation>,
    latest_cpu: Option<ResizeOperation>,
    latest_memory: Option<ResizeOperation>,
}

struct GuestFreeze {
    attempt: String,
    gate: Option<InputGate>,
    synced: bool,
    writeback: bool,
    active_host_shares: Option<ActiveHostShareRefs>,
}

struct CapturedSnapshotState {
    freeze_attempt: Option<String>,
    bytes: u64,
    disks: Vec<DiskGenerationManifest>,
    owned_volumes: Vec<OwnedVolumeCapture>,
    disk_topology: Vec<UnkernelDiskTopologyEntry>,
    pause_generation: u64,
    available_mounts_synced: bool,
}

/// Removes an exclusively claimed capture directory if publication does not complete.
struct CaptureDirGuard(Option<PathBuf>);

/// Negotiated configuration-retention evidence flags for a checkpoint request.
#[derive(Clone, Copy, Debug, Default)]
struct RetentionRequest {
    retain_configuration: bool,
    storage: bool,
    block_capacity: bool,
    exec_limits: bool,
    freeze_resources: bool,
}

/// Host-only control handler for an `unkernel` sandbox process.
pub(crate) struct UnkernelControlHandler {
    boot_vcpus: u8,
    max_vcpus: u8,
    target_vcpus: AtomicU32,
    actual_vcpus: AtomicU32,
    boot_memory_mib: u32,
    max_memory_mib: u32,
    target_memory_mib: AtomicU64,
    actual_memory_mib: AtomicU64,
    shared_memory_limit_bytes: Arc<AtomicU64>,
    runtime_boot_id: String,
    resize_history: Mutex<ResizeHistory>,
    checkpoints_dir: PathBuf,
    worker_control_sock: Option<PathBuf>,
    #[cfg_attr(not(unix), allow(dead_code))]
    worker_pid: Arc<AtomicU32>,
    paused: Mutex<Option<GuestFreeze>>,
    capture_authority: Option<UnkernelCaptureAuthority>,
    disk_authority: Option<UnkernelDiskAuthority>,
    workload_control: Option<Arc<WorkloadControl>>,
    branch_resources: Vec<ResourceDescriptor>,
    captured_agent_ready: Mutex<Option<String>>,
    #[cfg(feature = "net")]
    secrets: Option<SecretsHandle>,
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
        #[cfg(feature = "net")] secrets: Option<SecretsHandle>,
    ) -> Self {
        let effective_max_vcpus = max_vcpus.max(vcpus);
        let effective_max_memory_mib = max_memory_mib.max(memory_mib);
        Self {
            boot_vcpus: vcpus,
            max_vcpus: effective_max_vcpus,
            target_vcpus: AtomicU32::new(u32::from(vcpus)),
            actual_vcpus: AtomicU32::new(u32::from(vcpus)),
            boot_memory_mib: memory_mib,
            max_memory_mib: effective_max_memory_mib,
            target_memory_mib: AtomicU64::new(u64::from(memory_mib)),
            actual_memory_mib: AtomicU64::new(u64::from(memory_mib)),
            shared_memory_limit_bytes,
            runtime_boot_id,
            resize_history: Mutex::new(ResizeHistory::default()),
            checkpoints_dir,
            worker_control_sock,
            worker_pid,
            paused: Mutex::new(None),
            capture_authority,
            disk_authority,
            workload_control,
            branch_resources,
            captured_agent_ready: Mutex::new(None),
            #[cfg(feature = "net")]
            secrets,
        }
    }

    /// Seed live CPU and memory targets (and observed actual capacities when known)
    /// on a restored or forked child so metrics, control queries, and subsequent
    /// capture receipts reflect the restored guest rather than stale boot defaults.
    pub(crate) fn set_initial_live_capacity(
        &self,
        cpus: u8,
        actual_cpus: Option<u8>,
        memory_mib: u32,
        actual_memory_mib: Option<u32>,
    ) {
        if cpus > 0 {
            let effective_cpus = actual_cpus.filter(|&n| n > 0).unwrap_or(cpus);
            self.target_vcpus.store(u32::from(cpus), Ordering::Release);
            self.actual_vcpus
                .store(u32::from(effective_cpus), Ordering::Release);
        }
        if memory_mib > 0 {
            let effective_mib = actual_memory_mib.filter(|&m| m > 0).unwrap_or(memory_mib);
            let target_mib = u64::from(memory_mib);
            let actual_mib = u64::from(effective_mib);
            self.target_memory_mib.store(target_mib, Ordering::Release);
            self.actual_memory_mib.store(actual_mib, Ordering::Release);
            self.shared_memory_limit_bytes
                .store(actual_mib.saturating_mul(1024 * 1024), Ordering::Release);
        }
    }

    /// Reconcile observed actual online vCPUs and effective guest memory reported
    /// by the worker without overwriting the requested target capacities.
    pub(crate) fn sync_actual_capacity(
        &self,
        actual_cpus: Option<u32>,
        actual_memory_mib: Option<u64>,
    ) {
        if let Some(cpus) = actual_cpus
            && cpus >= 1
            && cpus <= u32::from(self.max_vcpus)
        {
            self.actual_vcpus.store(cpus, Ordering::Release);
        }
        if let Some(mib) = actual_memory_mib
            && mib >= 1
            && mib <= u64::from(self.max_memory_mib)
        {
            self.actual_memory_mib.store(mib, Ordering::Release);
            self.shared_memory_limit_bytes
                .store(mib.saturating_mul(1024 * 1024), Ordering::Release);
        }
    }

    fn current_vcpus(&self) -> u8 {
        self.target_vcpus
            .load(Ordering::Acquire)
            .min(u32::from(u8::MAX)) as u8
    }

    fn actual_vcpus_u8(&self) -> u8 {
        self.actual_vcpus
            .load(Ordering::Acquire)
            .min(u32::from(u8::MAX)) as u8
    }

    fn current_memory_mib(&self) -> u32 {
        self.target_memory_mib
            .load(Ordering::Acquire)
            .min(u64::from(u32::MAX)) as u32
    }

    fn actual_memory_mib_u32(&self) -> u32 {
        self.actual_memory_mib
            .load(Ordering::Acquire)
            .min(u64::from(u32::MAX)) as u32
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

    fn has_unavailable_mount(&self) -> bool {
        self.branch_resources.iter().any(|resource| {
            resource
                .binding
                .get("unavailable")
                .is_some_and(|value| value == "true")
        })
    }

    fn captured_resources(&self, available_mounts_synced: bool) -> Vec<ResourceDescriptor> {
        let mut resources = self.branch_resources.clone();
        let ready_json = self
            .captured_agent_ready
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .unwrap_or_else(|| {
                serde_json::to_string(&Ready::default()).unwrap_or_else(|_| "{}".into())
            });
        let mut agent_binding = BTreeMap::from([("ready".into(), ready_json)]);
        let unavailable = self.has_unavailable_mount();
        if unavailable {
            agent_binding.insert(
                "available_mounts_synced".into(),
                available_mounts_synced.to_string(),
            );
        }
        agent_binding.insert(
            "external_mounts_synced".into(),
            (available_mounts_synced && !unavailable).to_string(),
        );
        resources.push(ResourceDescriptor {
            id: "guest:agentd".into(),
            kind: "agent".into(),
            treatment: ResourceTreatment::Serialize,
            binding: agent_binding,
        });
        if let Some(disk_auth) = &self.disk_authority {
            for volume in &disk_auth.owned_volumes {
                let flags = BootstrapMountFlags {
                    readonly: volume.mount.options.readonly,
                    noexec: volume.mount.options.noexec,
                    nosuid: volume.mount.options.nosuid,
                    nodev: volume.mount.options.nodev,
                };
                match &volume.source {
                    UnkernelOwnedVolumeSource::Directory { .. } => {
                        let mount = BootstrapDirMount {
                            tag: volume.mount_id.clone(),
                            guest_path: volume.mount.guest.clone(),
                            flags,
                        };
                        let guest_mount =
                            serde_json::to_string(&mount).unwrap_or_else(|_| "{}".into());
                        let device_id = format!("virtio_fs:{}", volume.mount_id);
                        resources.push(ResourceDescriptor {
                            id: device_id.clone(),
                            kind: "fs".into(),
                            treatment: ResourceTreatment::Serialize,
                            binding: BTreeMap::from([
                                ("role".into(), "owned_directory".into()),
                                ("device_id".into(), device_id),
                                ("guest_tag".into(), volume.mount_id.clone()),
                                ("guest_mount".into(), guest_mount),
                            ]),
                        });
                    }
                    UnkernelOwnedVolumeSource::Disk { .. } => {
                        let mount_options =
                            serde_json::to_string(&flags).unwrap_or_else(|_| "{}".into());
                        resources.push(ResourceDescriptor {
                            id: format!("block:{}", volume.mount_id),
                            kind: "block".into(),
                            treatment: ResourceTreatment::Serialize,
                            binding: BTreeMap::from([
                                ("device_id".into(), volume.mount_id.clone()),
                                ("managed_disk".into(), "true".into()),
                                ("lifecycle_owned".into(), "true".into()),
                                ("guest_path".into(), volume.mount.guest.clone()),
                                ("mount_options".into(), mount_options),
                                ("fstype".into(), "ext4".into()),
                            ]),
                        });
                    }
                }
            }
            for ext in &*disk_auth
                .external_disks
                .lock()
                .unwrap_or_else(|e| e.into_inner())
            {
                resources.push(ResourceDescriptor {
                    id: format!("block:{}", ext.provider.device_id()),
                    kind: "block".into(),
                    treatment: ResourceTreatment::Reconnect,
                    binding: ext.provider.binding().clone(),
                });
            }
        }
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
        let current = self.actual_memory_mib.load(Ordering::Acquire);
        MemoryState {
            boot_mib: u64::from(self.boot_memory_mib),
            target_mib: target,
            current_mib: current,
            max_mib: u64::from(self.max_memory_mib),
        }
    }

    fn cpu_state(&self) -> CpuState {
        let target = self.target_vcpus.load(Ordering::Acquire);
        let actual = self.actual_vcpus.load(Ordering::Acquire);
        CpuState {
            possible: u32::from(self.max_vcpus),
            requested_online: target,
            actual_online: actual,
            enforced: actual,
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
            match UnkernelBackend::request_worker_set_cpus_checked(worker_sock, online) {
                Ok(actual) => actual,
                Err((err, actual)) => {
                    if let Some(actual) = actual
                        && actual >= 1
                        && actual <= max
                    {
                        self.actual_vcpus.store(actual, Ordering::Release);
                    }
                    return Err(err);
                }
            }
        } else {
            online
        };
        self.target_vcpus.store(applied, Ordering::Release);
        self.actual_vcpus.store(applied, Ordering::Release);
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
            match UnkernelBackend::request_worker_set_memory_checked(worker_sock, total_mib) {
                Ok(actual) => actual,
                Err((err, actual)) => {
                    if let Some(actual) = actual
                        && actual >= 1
                        && actual <= max
                    {
                        // Preserve requested `target_memory_mib` on rejection so source config
                        // and descendant checkpoints stay consistent when boot ballooning fell
                        // short of the requested size, while keeping actual/metrics accurate.
                        self.actual_memory_mib.store(actual, Ordering::Release);
                        self.shared_memory_limit_bytes
                            .store(actual.saturating_mul(1024 * 1024), Ordering::Release);
                    }
                    return Err(err);
                }
            }
        } else {
            total_mib
        };
        self.target_memory_mib.store(applied, Ordering::Release);
        self.actual_memory_mib.store(applied, Ordering::Release);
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

    fn parse_retention_request(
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
        fs::create_dir_all(&self.checkpoints_dir)
            .map_err(|err| format!("create checkpoint store: {err}"))?;
        match fs::create_dir(dir) {
            Ok(()) => Ok(CaptureDirGuard(Some(dir.to_path_buf()))),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                Err("checkpoint identity is already published".into())
            }
            Err(err) => Err(format!("create checkpoint dir {}: {err}", dir.display())),
        }
    }

    fn handle_checkpoint_create(&self, request: CheckpointCreate) -> Response {
        let Some(worker_sock) = &self.worker_control_sock else {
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
            worker_sock,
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
                // `objects/` + `layers/`) so `snap create --full`, `snap verify`, `snap export/import`,
                // and `snap restore` all work through the standard Microsandbox checkpoint pipeline.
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
                fs::write(&checkpoint_json_path, &checkpoint_bytes).map_err(|err| {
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
            return Err("wasm worker is not running".into());
        }
        // SAFETY: `pid` is our direct unkernel worker child process.
        let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGSTOP) };
        if rc != 0 {
            return Err(format!(
                "SIGSTOP wasm worker {pid} failed: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    #[cfg(windows)]
    fn signal_worker_stop(&self) -> Result<(), String> {
        let pid = self.worker_pid.load(Ordering::Acquire);
        if pid == 0 {
            return Err("wasm worker is not running".into());
        }
        windows_suspend_or_resume_process(pid, true)
    }

    #[cfg(not(any(unix, windows)))]
    fn signal_worker_stop(&self) -> Result<(), String> {
        Err("wasm runtime: live VM pause is only supported on Unix and Windows hosts".into())
    }

    #[cfg(unix)]
    fn signal_worker_cont(&self) -> Result<(), String> {
        let pid = self.worker_pid.load(Ordering::Acquire);
        if pid == 0 {
            return Err("wasm worker is not running".into());
        }
        // SAFETY: `pid` is our direct unkernel worker child process.
        let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGCONT) };
        if rc != 0 {
            return Err(format!(
                "SIGCONT wasm worker {pid} failed: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    #[cfg(windows)]
    fn signal_worker_cont(&self) -> Result<(), String> {
        let pid = self.worker_pid.load(Ordering::Acquire);
        if pid == 0 {
            return Err("wasm worker is not running".into());
        }
        windows_suspend_or_resume_process(pid, false)
    }

    #[cfg(not(any(unix, windows)))]
    fn signal_worker_cont(&self) -> Result<(), String> {
        Err("wasm runtime: live VM resume is only supported on Unix and Windows hosts".into())
    }

    fn handle_pause(&self, request: Pause) -> Response {
        let required = request
            .guest_flush
            .unwrap_or_default()
            .requires_writeback(false);
        let mut paused = self.paused.lock().unwrap_or_else(|e| e.into_inner());
        let mut pause = || -> Result<(), String> {
            if let Some(freeze) = paused.as_ref() {
                return Self::check_pause_coverage(freeze, required);
            }
            let attempt = format!("pause-{:032x}", rand::random::<u128>());
            let freeze = self.freeze_guest(&attempt, required, false)?;
            if let Err(err) = self.signal_worker_stop() {
                self.thaw_guest(&freeze)?;
                return Err(err);
            }
            *paused = Some(freeze);
            Ok(())
        };
        match pause() {
            Ok(()) => Self::pause_response(true),
            Err(err) => Response::error(ControlError::rejected("pause_failed", &err), err),
        }
    }

    fn check_pause_coverage(freeze: &GuestFreeze, required: bool) -> Result<(), String> {
        if required && !freeze.writeback {
            return Err("required guest flush was not acknowledged at pause; resume and pause with required writeback".into());
        }
        Ok(())
    }

    fn handle_resume(&self) -> Response {
        let mut paused = self.paused.lock().unwrap_or_else(|e| e.into_inner());
        let Some(freeze) = paused.as_ref() else {
            return Self::pause_response(false);
        };
        if let Err(err) = self
            .signal_worker_cont()
            .and_then(|()| self.thaw_guest(freeze))
        {
            let _ = self.signal_worker_stop();
            return Response::error(ControlError::rejected("resume_failed", &err), err);
        }
        *paused = None;
        Self::pause_response(false)
    }

    fn handle_pause_state(&self) -> Response {
        Self::pause_response(
            self.paused
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_some(),
        )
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
        if id.is_empty()
            || id.len() > 128
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(format!(
                "{label} must be 1-128 ASCII letters, digits, '-' or '_'"
            ));
        }
        Ok(())
    }

    /// Keep the input gate, workload latch and worker hold nested in that order.
    /// A disk-only capture needs the same guest barrier but has no memory image.
    fn capture_live(
        &self,
        worker: &Path,
        attempt: &str,
        dir: &Path,
        memory: Option<&Path>,
        policy: Option<microsandbox_types::GuestFlush>,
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

    #[allow(clippy::too_many_arguments)]
    fn capture_live_with_finalize<T>(
        &self,
        worker: &Path,
        attempt: &str,
        dir: &Path,
        memory: Option<&Path>,
        policy: Option<microsandbox_types::GuestFlush>,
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
            if !disk_only && self.available_mount_tags().next().is_some() {
                if !freeze.synced {
                    return Err(
                        "cannot capture memory: guest failed to sync mounted 9P filesystem(s)"
                            .into(),
                    );
                }
                if freeze.active_host_shares.is_none() {
                    return Err(
                        "cannot capture memory without guest 9P active-reference evidence; \
                         retry or restart the sandbox"
                            .into(),
                    );
                }
            }
            let (disk_sizes, worker_state) =
                UnkernelBackend::request_worker_flush_disks_with_state(worker)
                    .map_err(|e| e.to_string())?;
            self.sync_actual_capacity(worker_state.cpus, worker_state.memory_mib);
            // Observe live configuration, script backing, and capacity strictly
            // inside the frozen capture window, before disk rollover and thaw.
            let journal_guard = (retention.retain_configuration)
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
                    let hold = UnkernelBackend::hold_worker(
                        worker,
                        &serde_json::json!({
                            "op": "hold_snapshot",
                            "path": staged,
                            "stop": false,
                            "active_host_shares": freeze.active_host_shares,
                        }),
                    )?;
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
                            if identity != Some(&serde_json::json!(disk.provider.worker_identity()))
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
            Self::check_pause_coverage(freeze, required)?;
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

    fn available_mount_tags(&self) -> impl Iterator<Item = &String> {
        self.branch_resources
            .iter()
            .filter(|resource| {
                resource
                    .binding
                    .get("unavailable")
                    .is_none_or(|value| value != "true")
            })
            .filter_map(|resource| resource.binding.get("guest_tag"))
            .chain(
                self.disk_authority
                    .iter()
                    .flat_map(|auth| &auth.owned_volumes)
                    .filter(|volume| {
                        matches!(volume.source, UnkernelOwnedVolumeSource::Directory { .. })
                    })
                    .map(|volume| &volume.mount_id),
            )
    }

    fn freeze_guest(
        &self,
        attempt: &str,
        required: bool,
        disk_only: bool,
    ) -> Result<GuestFreeze, String> {
        if attempt.is_empty()
            || attempt.len() > 128
            || !attempt.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(
                "freeze attempt id must be 1-128 printable ASCII bytes without spaces".into(),
            );
        }
        if required
            && !disk_only
            && self
                .disk_authority
                .as_ref()
                .is_some_and(|auth| !auth.unavailable_disks.is_empty())
        {
            return Err("required guest flush cannot sync an unavailable external disk".into());
        }
        if required && self.has_unavailable_mount() {
            return Err("required guest flush cannot sync an unavailable external mount".into());
        }
        let Some(workload) = &self.workload_control else {
            if required {
                return Err("required guest flush has no workload control channel".into());
            }
            return Ok(GuestFreeze {
                attempt: attempt.into(),
                gate: None,
                synced: false,
                writeback: false,
                active_host_shares: None,
            });
        };
        let auth = self
            .disk_authority
            .as_ref()
            .ok_or("missing disk authority")?;
        let mut selectors: Vec<_> = self.available_mount_tags().cloned().collect();
        if required {
            selectors.push("path:/".to_string());
            for volume in &auth.owned_volumes {
                if matches!(volume.source, UnkernelOwnedVolumeSource::Disk { .. }) {
                    selectors.push(format!("path:{}", volume.mount.guest));
                }
            }
            // Disk-only capture excludes independent external disks; only flush them on full capture/pause.
            if !disk_only {
                for ext in &*auth
                    .external_disks
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                {
                    selectors.push(format!("path:{}", ext.guest_path));
                }
            }
        }
        let gate = workload.gate();
        let mut sent = false;
        // agentd bounds syncfs at 20 seconds. Leave time for the reply and for
        // a separate continuation request even if freeze timed out.
        let timeout = Duration::from_secs(30);
        let frozen = auth.tokio_handle.block_on(async {
            let host_input = tokio::time::timeout(timeout, workload.parked_position())
                .await
                .map_err(|_| "timed out parking guest input")??;
            let freeze = WorkloadFreeze {
                external_mount_tags: selectors.clone(),
                attempt_id: attempt.into(),
                host_input,
            };
            let message = Message::with_payload(MessageType::WorkloadFreeze, 0, &freeze)
                .map_err(|e| e.to_string())?;
            let rx = workload.enqueue_request(message, attempt)?;
            sent = true;
            let reply = tokio::time::timeout(timeout, rx)
                .await
                .map_err(|_| "guest freeze timed out")?
                .map_err(|_| "workload reply channel closed")??;
            if reply.t != MessageType::WorkloadFrozen {
                let core_error = reply.payload::<CoreError>().ok();
                let is_unavailable = core_error
                    .as_ref()
                    .and_then(|err| err.workload_failure.as_ref())
                    .is_some_and(|failure| {
                        failure.disposition == WorkloadFailureDisposition::Unavailable
                    });
                if is_unavailable {
                    sent = false;
                }
                let detail = core_error
                    .map(|err| err.message)
                    .unwrap_or_else(|| format!("unexpected reply {:?}", reply.t));
                return Err(format!("guest freeze rejected: {detail}"));
            }
            let frozen = reply
                .payload::<WorkloadFrozen>()
                .map_err(|e| e.to_string())?;
            let active_host_shares = reply
                .payload::<FreezeResourceEvidence>()
                .ok()
                .and_then(|evidence| evidence.active_host_shares);
            if frozen.attempt_id != attempt {
                return Err("guest acknowledged a different freeze attempt".into());
            }
            workload.update_credit(frozen.input_credit)?;
            tokio::time::timeout(
                timeout,
                workload.wait_bulk_cut(frozen.guest_bulk_bytes_target),
            )
            .await
            .map_err(|_| "timed out draining guest bulk output")??;
            // This protocol version reports one all-or-nothing result for the entire selector set.
            if required && !frozen.external_mounts_synced {
                return Err(format!(
                    "required guest flush failed: guest did not sync every requested mount ({})",
                    selectors.join(", ")
                ));
            }
            Ok((
                frozen.external_mounts_synced && !selectors.is_empty(),
                active_host_shares,
            ))
        });
        let mut freeze = GuestFreeze {
            attempt: attempt.into(),
            gate: Some(gate),
            synced: false,
            writeback: required,
            active_host_shares: None,
        };
        match frozen {
            Ok((synced, active_host_shares)) => {
                freeze.synced = synced;
                freeze.active_host_shares = active_host_shares;
                Ok(freeze)
            }
            Err(err) => {
                if sent {
                    self.thaw_guest(&freeze)
                        .map_err(|cleanup| format!("{err}; {cleanup}"))?;
                } else if let Some(gate) = &freeze.gate {
                    gate.release();
                }
                Err(err)
            }
        }
    }

    fn thaw_guest(&self, freeze: &GuestFreeze) -> Result<(), String> {
        let Some(gate) = &freeze.gate else {
            return Ok(());
        };
        let workload = self
            .workload_control
            .as_ref()
            .ok_or("missing workload control")?;
        let auth = self
            .disk_authority
            .as_ref()
            .ok_or("missing disk authority")?;
        let attempt = freeze.attempt.as_str();
        let timeout = Duration::from_secs(30);
        auth.tokio_handle.block_on(async {
            let thaw = WorkloadThaw {
                attempt_id: attempt.into(),
                mode: WorkloadThawMode::Continue,
            };
            let message = Message::with_payload(MessageType::WorkloadThaw, 0, &thaw)
                .map_err(|e| e.to_string())?;
            let reply = tokio::time::timeout(timeout, workload.request(message, attempt))
                .await
                .map_err(|_| "guest thaw timed out")??;
            if reply.t != MessageType::WorkloadThawed
                || reply
                    .payload::<WorkloadThawed>()
                    .map_err(|e| e.to_string())?
                    .attempt_id
                    != attempt
            {
                return Err("guest did not acknowledge workload thaw".to_string());
            }
            Ok::<_, String>(())
        })?;
        gate.release();
        Ok(())
    }

    fn handle_disk_checkpoint_create(&self, request: DiskCheckpointCreate) -> Response {
        let (Some(worker_sock), Some(disk_auth)) =
            (&self.worker_control_sock, &self.disk_authority)
        else {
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
                worker_sock,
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
                            fs::write(&manifest_path, bytes).map_err(|e| e.to_string())
                        })
                        .map_err(|err| format!("write disk generation manifest: {err}"))?;

                    let config_root = crate::retention::disk_configuration_root(&disk_manifest)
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

    /// No guest I/O is admitted to the replacement until the journal is durable.
    /// Losing the stream after an uncertain rename fences the worker for recovery.
    fn publish_disk(
        worker: &Path,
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
        let hold = UnkernelBackend::hold_worker(
            worker,
            &serde_json::json!({
                "op": "stage_disk", "guest_name": spec.guest_name, "spec": spec,
            }),
        )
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

    fn publish_root(
        worker: &Path,
        authority: &UnkernelDiskAuthority,
        slot: &mut UnkernelDiskSpec,
        spec: &UnkernelDiskSpec,
        generation: u64,
        new_head: bool,
    ) -> Result<u64, String> {
        let layers: Vec<_> = Self::effective_layers(spec)
            .into_iter()
            .map(|layer| (layer.path, layer.format))
            .collect();
        let device = match spec.guest_name.as_str() {
            "wdb" => "vdb",
            "wda" => "vda",
            other => other,
        };
        Self::publish_disk(worker, slot, spec, new_head, || {
            crate::checkpoint::persist_runtime_owned_root_chain(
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
    fn rollover_and_stage_root_disk(
        worker_sock: &Path,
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
            unavailable: false,
            size_bytes: None,
            rebindable: true,
        };

        Self::publish_root(
            worker_sock,
            disk_auth,
            &mut disks_guard[root_idx],
            &next_spec,
            generation,
            true,
        )?;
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

    /// Capture every registered sandbox-owned volume (directory or block disk) into `dest_dir`.
    ///
    /// - Owned directory volumes are snapshotted via [`OwnedDirectorySnapshot::capture`] into
    ///   `<dest_dir>/owned/<mount_id>`.
    /// - Owned block devices adopt a private head before publishing its journal.
    fn capture_owned_volumes(
        worker_sock: &Path,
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
                    microsandbox_utils::private_file::create_private_dir_all(&owned_root).map_err(
                        |err| {
                            format!(
                                "create owned directory root {}: {err}",
                                owned_root.display()
                            )
                        },
                    )?;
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
                    let prepared = crate::checkpoint::prepare_owned_disk_capture(
                        &disk_auth.runtime_dir,
                        &volume.mount_id,
                        source_path,
                        *readonly,
                        &disk_auth.tokio_handle,
                        dest_dir,
                        pause_generation,
                    )?;
                    let head = prepared.layers.last().ok_or("missing owned disk head")?;
                    let spec = UnkernelDiskSpec {
                        guest_name: guest_name.clone(),
                        path: head.path.clone(),
                        format: head.format.clone(),
                        readonly: *readonly,
                        layers: prepared
                            .layers
                            .iter()
                            .map(|l| UnkernelDiskLayerSpec {
                                path: l.path.clone(),
                                format: l.format.clone(),
                            })
                            .collect(),
                        unavailable: false,
                        size_bytes: None,
                        rebindable: true,
                    };
                    Self::publish_disk(worker_sock, slot, &spec, true, || prepared.publish())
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

    fn handle_branch_create(&self, request: BranchCreate) -> Response {
        let (Some(worker_sock), Some(disk_auth)) =
            (&self.worker_control_sock, &self.disk_authority)
        else {
            return Response::error(
                ControlError::rejected(
                    "unsupported_operation",
                    "wasm runtime: worker control and disk authority are required for branching",
                ),
                "wasm runtime: worker control and disk authority are required for branching",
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

        let capture_result = self.capture_live(
            worker_sock,
            &request.branch_id,
            &staging,
            Some(&ram_tmp),
            request.guest_flush,
            request.record_integrity,
        );

        let CapturedSnapshotState {
            freeze_attempt,
            bytes,
            disks,
            owned_volumes,
            disk_topology,
            pause_generation,
            available_mounts_synced,
        } = match capture_result {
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
                "stage wasm branch memory {} -> {}: link={link_err}, copy={copy_err}",
                ram_path.display(),
                closure_memory.display()
            );
            return Response::error(ControlError::rejected("branch_failed", &msg), msg);
        }

        let live_cpus = self.current_vcpus();
        let live_memory_mib = self.current_memory_mib();
        let actual_cpus = self.actual_vcpus_u8();
        let actual_memory_mib = self.actual_memory_mib_u32();
        let manifest = UnkernelCheckpointManifest {
            backend: AGENT_BACKEND_WASM.to_owned(),
            version: 1,
            workload_frozen: freeze_attempt.is_some(),
            freeze_attempt,
            checkpoint_id: request.branch_id.clone(),
            memory_file: UNKERNEL_CHECKPOINT_MEMORY.to_owned(),
            memory_bytes: bytes,
            cpus: live_cpus,
            memory_mib: live_memory_mib,
            live_cpus: Some(live_cpus),
            live_memory_mib: Some(live_memory_mib),
            actual_cpus: Some(actual_cpus),
            actual_memory_mib: Some(actual_memory_mib),
            disks: disk_topology,
        };
        let manifest_bytes = match serde_json::to_vec_pretty(&manifest) {
            Ok(b) => b,
            Err(err) => {
                let _ = fs::remove_dir_all(&staging);
                let msg = format!("serialize wasm branch manifest: {err}");
                return Response::error(ControlError::rejected("branch_failed", &msg), msg);
            }
        };
        if let Err(err) = fs::write(staging.join(UNKERNEL_CHECKPOINT_MANIFEST), &manifest_bytes) {
            let _ = fs::remove_dir_all(&staging);
            let msg = format!("write wasm branch manifest: {err}");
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
            architecture: env::consts::ARCH.to_string(),
            pause_generation,
            execution_state,
            devices: Vec::new(),
            resources: self.captured_resources(available_mounts_synced),
            disks,
            owned_volumes,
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

    async fn guest_root_disk_request(
        client: &AgentClient,
        message_type: MessageType,
        size_bytes: u64,
    ) -> Result<GuestRootDiskState, String> {
        let request = GuestRootDiskGrow { size_bytes };
        let reply = tokio::time::timeout(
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

    fn handle_root_disk_grow(&self, request: RootDiskGrow) -> Response {
        let started = Instant::now();
        let (Some(worker_sock), Some(disk_auth)) =
            (&self.worker_control_sock, &self.disk_authority)
        else {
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
        // A previous raw grow can leave the host length ahead of kwblk. Reopen
        // and notify even if the worker already refreshed its cached size.
        if request.size_bytes == current_bytes
            && current_layers.last().is_some_and(|l| l.format == "raw")
            && let Err(err) = UnkernelBackend::request_worker_rebind_disk(
                worker_sock,
                root_guest_name,
                &disks_guard[root_idx],
            )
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
        let rebound_size = if request.size_bytes == current_bytes {
            // A previous attempt may have committed the device but not ext4.
            current_bytes
        } else {
            if let Err(err) = UnkernelBackend::send_worker_control_request(
                worker_sock,
                &serde_json::json!({
                    "op": "resize_preflight", "guest_name": root_guest_name,
                }),
            ) {
                if was_paused {
                    let _ = self.signal_worker_stop();
                }
                let msg = err.to_string();
                return Response::error(ControlError::rejected("root_disk_grow_failed", &msg), msg);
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
                    "qcow2",
                )) {
                    if was_paused {
                        let _ = self.signal_worker_stop();
                    }
                    let msg = format!("create grown qcow2 overlay {}: {err}", grown_path.display());
                    return Response::error(
                        ControlError::rejected("root_disk_grow_failed", &msg),
                        msg,
                    );
                }
                let mut next_layers = current_layers.clone();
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
                    unavailable: false,
                    size_bytes: None,
                    rebindable: true,
                }
            };

            match Self::publish_root(
                worker_sock,
                disk_auth,
                &mut disks_guard[root_idx],
                &next_spec,
                disk_auth.generation.load(Ordering::Acquire),
                head_layer.format != "raw",
            ) {
                Ok(size) => size,
                Err(msg) => {
                    if was_paused {
                        let _ = self.signal_worker_stop();
                    }
                    return Response::error(
                        ControlError::rejected("root_disk_grow_failed", &msg),
                        msg,
                    );
                }
            }
        };
        drop(disks_guard);

        if was_paused {
            let _ = self.signal_worker_stop();
        }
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

    fn handle_disk_compact(&self, request: DiskCompact) -> Response {
        let started = Instant::now();
        let (Some(worker_sock), Some(disk_auth)) =
            (&self.worker_control_sock, &self.disk_authority)
        else {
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
            let head = layers.last().expect("compaction retains writable head");
            let next_spec = UnkernelDiskSpec {
                guest_name: guest_name.clone(),
                path: head.path.clone(),
                format: head.format.clone(),
                readonly: disks_guard[idx].readonly,
                layers: layers
                    .into_iter()
                    .map(|layer| UnkernelDiskLayerSpec {
                        path: layer.path,
                        format: layer.format,
                    })
                    .collect(),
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
            let rebound = Self::publish_disk(
                worker_sock,
                &mut disks_guard[idx],
                &next_spec,
                false,
                || {
                    cleanup = Some(plan.publish()?);
                    Ok(())
                },
            );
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
                            "wasm runtime: secret updates require the net feature",
                        ),
                        "wasm runtime: live secret reconfiguration is unavailable",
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
            ControlOperation::Pause(request) => self.handle_pause(request),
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
                    "runtime boot id does not match the active wasm instance",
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
                // Order CPU and memory updates by memory direction so rollback never
                // has to shrink guest RAM under pressure:
                // - Growing or keeping RAM (`total_mib >= prev_actual_mem`): apply CPUs
                //   first (a CPU hotplug failure leaves memory untouched), then deflate
                //   balloon to grow RAM.
                // - Shrinking RAM (`total_mib < prev_actual_mem`): apply memory shrink
                //   first (atomic in-kernel rollback on ENOMEM), then apply CPUs; if CPU
                //   hotplug fails, roll back memory by deflating back up to `prev_actual_mem`.
                let prev_target_cpus = self.target_vcpus.load(Ordering::Acquire);
                let prev_actual_cpus = self.actual_vcpus.load(Ordering::Acquire);
                let prev_target_mem = self.target_memory_mib.load(Ordering::Acquire);
                let prev_actual_mem = self.actual_memory_mib.load(Ordering::Acquire);
                let (applied_cpu, applied_mem) = if total_mib >= prev_actual_mem {
                    let applied_cpu = self
                        .apply_cpu_target(online)
                        .map_err(|msg| ControlError::rejected("invalid_request", &msg))?;
                    let applied_mem = match self.apply_memory_target(total_mib) {
                        Ok(state) => state,
                        Err(msg) => {
                            if applied_cpu.actual_online != prev_actual_cpus
                                && let Err(rollback_err) = self.apply_cpu_target(prev_actual_cpus)
                            {
                                return Err(ControlError::rejected(
                                    "invalid_request",
                                    format!("{msg}; CPU rollback failed: {rollback_err}"),
                                ));
                            }
                            self.target_vcpus.store(prev_target_cpus, Ordering::Release);
                            return Err(ControlError::rejected("invalid_request", &msg));
                        }
                    };
                    (applied_cpu, applied_mem)
                } else {
                    let applied_mem = self
                        .apply_memory_target(total_mib)
                        .map_err(|msg| ControlError::rejected("invalid_request", &msg))?;
                    let applied_cpu = match self.apply_cpu_target(online) {
                        Ok(state) => state,
                        Err(msg) => {
                            if applied_mem.current_mib != prev_actual_mem
                                && let Err(rollback_err) = self.apply_memory_target(prev_actual_mem)
                            {
                                return Err(ControlError::rejected(
                                    "invalid_request",
                                    format!("{msg}; memory rollback failed: {rollback_err}"),
                                ));
                            }
                            self.target_memory_mib
                                .store(prev_target_mem, Ordering::Release);
                            return Err(ControlError::rejected("invalid_request", &msg));
                        }
                    };
                    (applied_cpu, applied_mem)
                };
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
            io::Error::last_os_error()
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
            "{op} wasm worker {pid} failed with NTSTATUS 0x{:08x}",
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
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::process::Command;
    use std::sync::atomic::AtomicBool;

    use microsandbox_protocol::bootstrap::{
        BootstrapDiskMount, BootstrapMountFlags, GuestBootstrap,
    };
    use microsandbox_protocol::restore_transport::GuestFrozen;
    use msb_krun::DiskImageFormat;
    use tokio::runtime::{Builder, Runtime};

    use crate::checkpoint::RuntimeOwnedAdditionalDisk;
    use crate::vm::DiskMountSpec;

    use super::*;

    #[test]
    fn unavailable_export_is_retained_without_claiming_complete_writeback() {
        let missing = ResourceDescriptor {
            id: "virtio:26:virtio_fs2".into(),
            kind: "virtiofs".into(),
            treatment: ResourceTreatment::Reconnect,
            binding: BTreeMap::from([
                ("role".into(), "external_bind".into()),
                ("guest_tag".into(), "missing".into()),
                ("unavailable".into(), "true".into()),
                ("lifecycle_owned".into(), "false".into()),
            ]),
        };
        let handler = UnkernelControlHandler::new(
            1,
            1,
            256,
            256,
            Arc::new(AtomicU64::new(256 << 20)),
            "boot-missing".into(),
            PathBuf::new(),
            None,
            Arc::new(AtomicU32::new(0)),
            None,
            None,
            None,
            vec![missing.clone()],
            #[cfg(feature = "net")]
            None,
        );

        assert!(handler.available_mount_tags().next().is_none());
        assert!(
            handler
                .freeze_guest("required", true, false)
                .is_err_and(|err| err.contains("unavailable"))
        );
        for synced in [false, true] {
            let resources = handler.captured_resources(synced);
            assert_eq!(resources[0], missing);
            let agent = &resources[1].binding;
            assert_eq!(agent["external_mounts_synced"], "false");
            assert_eq!(agent["available_mounts_synced"], synced.to_string());
        }
    }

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

        // An idempotent pause must not manufacture writeback evidence.
        let required = Pause {
            guest_flush: Some(microsandbox_types::GuestFlush::Required),
        };
        assert!(matches!(
            handler.handle_pause(required).framed,
            Reply::Error(_)
        ));
        assert!(matches!(handler.handle_pause_state().framed, Reply::Pause(state) if state.paused));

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
        let stop_flag = Arc::new(AtomicBool::new(false));
        let server_stop = Arc::clone(&stop_flag);
        let refreshes = Arc::new(AtomicU32::new(0));
        let worker_refreshes = Arc::clone(&refreshes);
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
                    Some("rebind_disk") => {
                        worker_refreshes.fetch_add(1, Ordering::Relaxed);
                        serde_json::json!({ "ok": true, "size": 196_608 })
                    }
                    Some("flush_disks" | "resize_preflight") => {
                        serde_json::json!({ "ok": true, "count": 1 })
                    }
                    Some("stage_disk") => {
                        let path = req["spec"]["path"].as_str().unwrap();
                        let size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
                        serde_json::json!({ "ok": true, "size": size, "held": true })
                    }
                    Some("hold_snapshot") => {
                        let out = req["path"].as_str().unwrap();
                        fs::write(out, b"MOCK_UNKERNEL_SNAPSHOT").unwrap();
                        serde_json::json!({ "ok": true, "bytes": 22, "held": true })
                    }
                    _ => serde_json::json!({ "ok": false, "error": "unknown" }),
                };
                let mut w = stream;
                let _ = writeln!(w, "{resp}");
                if resp["held"] == true {
                    std::thread::spawn(move || {
                        let mut action = String::new();
                        reader.read_line(&mut action).unwrap();
                        assert_eq!(action.trim(), "commit");
                        writeln!(w, r#"{{"ok":true}}"#).unwrap();
                    });
                }
            }
        });

        let rt = Builder::new_current_thread().enable_all().build().unwrap();
        let disk_authority = UnkernelDiskAuthority {
            sandboxes_dir: sandboxes_dir.clone(),
            source_name: "parent-sbx".into(),
            runtime_dir: runtime_dir.clone(),
            agent_sock: None,
            launch_base: Some(base_raw.clone()),
            tokio_handle: rt.handle().clone(),
            root_guest_name: Some("wda".into()),
            disks: Mutex::new(vec![UnkernelDiskSpec {
                guest_name: "wda".into(),
                path: base_raw.clone(),
                format: "raw".into(),
                readonly: false,
                layers: Vec::new(),
                unavailable: false,
                size_bytes: None,
                rebindable: true,
            }]),
            owned_mounts: Vec::new(),
            owned_volumes: Vec::new(),
            external_disks: Mutex::new(Vec::new()),
            unmanaged_disks: Vec::new(),
            unavailable_disks: Vec::new(),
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

        // The initial flat disk has no explicit chain. Its first growth must still
        // persist a usable journal before any snapshot supplies a layered spec.
        let grown = handler.handle_root_disk_grow(RootDiskGrow {
            size_bytes: 196_608,
        });
        assert!(matches!(grown.framed, Reply::RootDisk(_)));
        assert_eq!(fs::metadata(&base_raw).unwrap().len(), 196_608);
        assert_eq!(
            crate::checkpoint::root_disk_generation(&runtime_dir).unwrap(),
            0
        );

        let retry = handler.handle_root_disk_grow(RootDiskGrow {
            size_bytes: 196_608,
        });
        assert!(matches!(retry.framed, Reply::RootDisk(_)));
        assert_eq!(refreshes.load(Ordering::Relaxed), 1);

        // 1. Three disk checkpoints -> creates a 4-layer chain (raw -> qcow2 -> qcow2 -> qcow2).
        for id in ["disk-cp-1", "disk-cp-2", "disk-cp-3"] {
            match handler
                .handle(
                    ControlOperation::DiskCheckpointCreate(DiskCheckpointCreate {
                        retain_configuration: None,
                        retain_configuration_block_capacity: None,
                        retain_configuration_exec_limits: None,
                        retain_configuration_freeze_resources: None,
                        retain_configuration_storage: None,
                        guest_flush: Some(microsandbox_types::GuestFlush::Skip),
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

        assert_eq!(
            crate::checkpoint::root_disk_generation(&runtime_dir).unwrap(),
            3
        );

        // 2. Grow root disk from 192 KiB -> 256 KiB via live qcow2 overlay + kwblk capacity notify.
        match handler
            .handle(
                ControlOperation::RootDiskGrow(RootDiskGrow {
                    size_bytes: 262_144,
                }),
                2,
            )
            .framed
        {
            Reply::RootDisk(state) => {
                assert_eq!(state.device_bytes, 262_144);
                assert_eq!(state.filesystem_bytes, 262_144);
            }
            Reply::Error(err) => panic!("root disk grow failed: {err:?}"),
            _ => panic!("expected RootDisk reply"),
        }

        // 3. Dry-run compaction reports 5 input layers -> 2 output layers (4 sealed -> 1).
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
                assert_eq!(res.input_layers, 5);
                assert_eq!(res.selected_layers, 4);
                assert_eq!(res.output_layers, 2);
            }
            Reply::Error(err) => panic!("dry-run compact failed: {err:?}"),
            _ => panic!("unexpected reply"),
        }

        // The first retained sealed layer is also linked into the third snapshot.
        let shared = runtime_dir.join("unkernel-root-gen-2.qcow2");
        let before = fs::read(&shared).unwrap();
        let snapshot_link = dir.path().join("sealed.qcow2");
        fs::hard_link(&shared, &snapshot_link).unwrap();

        let partial = handler.handle_disk_compact(DiskCompact {
            target: DiskCompactionTarget::Root,
            layers: Some(2),
            dry_run: false,
        });
        assert!(
            matches!(partial.framed, Reply::DiskCompact(ref result) if result.output_layers == 4)
        );
        assert_eq!(fs::read(snapshot_link).unwrap(), before);

        // 4. Merge the remaining sealed layers into one base below the writable head.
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
        let _ = UnixStream::connect(&sock_path);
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

    #[cfg(unix)]
    #[test]
    fn owned_directory_and_disk_volumes_capture_in_disk_full_and_branch_checkpoints() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sandboxes_dir = dir.path().join("sandboxes");
        let source_dir = sandboxes_dir.join("src-sbx");
        let runtime_dir = source_dir.join("runtime");
        let checkpoints_dir = source_dir.join("checkpoints");
        let child_dir = sandboxes_dir.join("child-sbx");
        let cache_dir = dir.path().join("cache");
        fs::create_dir_all(runtime_dir.join("host-state")).unwrap();
        fs::create_dir_all(&checkpoints_dir).unwrap();
        fs::create_dir_all(&child_dir).unwrap();
        fs::write(child_dir.join(".branch-reservation"), "branch-owned-1").unwrap();

        // Create writable root raw disk.
        let root_raw = runtime_dir.join("upper.raw");
        fs::write(&root_raw, vec![0u8; 64 * 1024]).unwrap();

        // Create owned directory volume + owned disk volume following sandbox layout.
        let owned_dir_mount = microsandbox_types::VolumeMount::Owned {
            guest: "/data-dir".into(),
            options: Default::default(),
            storage: microsandbox_types::OwnedVolumeStorage::Directory { quota_mib: None },
            stat_virtualization: microsandbox_types::StatVirtualization::Strict,
            host_permissions: microsandbox_types::HostPermissions::Private,
        };
        let owned_dir_id = microsandbox_types::owned_volume_mount_id("/data-dir");
        let owned_dir_host = source_dir.join("owned-volumes").join(&owned_dir_id);
        fs::create_dir_all(&owned_dir_host).unwrap();
        fs::write(owned_dir_host.join("note.txt"), b"owned-dir-payload").unwrap();

        let owned_disk_mount = microsandbox_types::VolumeMount::Owned {
            guest: "/data-disk".into(),
            options: Default::default(),
            storage: microsandbox_types::OwnedVolumeStorage::Disk { capacity_mib: 1 },
            stat_virtualization: microsandbox_types::StatVirtualization::Strict,
            host_permissions: microsandbox_types::HostPermissions::Private,
        };
        let owned_disk_id = microsandbox_types::owned_volume_mount_id("/data-disk");
        let owned_disk_dir = source_dir.join("owned-volumes").join(&owned_disk_id);
        fs::create_dir_all(&owned_disk_dir).unwrap();
        let owned_disk_raw = owned_disk_dir.join("disk.raw");
        fs::write(&owned_disk_raw, vec![0x5au8; 1024 * 1024]).unwrap();

        // Mock worker control socket accepting flush_disks, snapshot, and rebind_disk.
        let worker_sock = dir.path().join("worker-control.sock");
        let listener = UnixListener::bind(&worker_sock).unwrap();
        let reject_owned = Arc::new(AtomicBool::new(false));
        let reject_owned_bg = Arc::clone(&reject_owned);
        let _server = std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    continue;
                }
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                let mut out = stream;
                match req["op"].as_str().unwrap_or("") {
                    "flush_disks" => {
                        let _ = writeln!(out, r#"{{"ok":true}}"#);
                    }
                    "hold_snapshot" => {
                        let out_path = PathBuf::from(req["path"].as_str().unwrap());
                        fs::write(&out_path, b"fake-unkernel-ram").unwrap();
                        let _ = writeln!(out, r#"{{"ok":true,"held":true,"bytes":17}}"#);
                    }
                    "stage_disk" => {
                        if req["guest_name"] == "wdb"
                            && reject_owned_bg.swap(false, Ordering::AcqRel)
                        {
                            writeln!(out, r#"{{"ok":false,"error":"owned rebind rejected"}}"#)
                                .unwrap();
                            continue;
                        }
                        let _ = writeln!(out, r#"{{"ok":true,"held":true,"size":65536}}"#);
                    }
                    other => {
                        let _ = writeln!(out, r#"{{"ok":false,"error":"unexpected {other}"}}"#);
                    }
                }
                if req["op"] == "hold_snapshot" || req["op"] == "stage_disk" {
                    std::thread::spawn(move || {
                        let mut action = String::new();
                        reader.read_line(&mut action).unwrap();
                        assert_eq!(action.trim(), "commit");
                        writeln!(out, r#"{{"ok":true}}"#).unwrap();
                    });
                }
            }
        });

        let rt = Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let disk_auth = UnkernelDiskAuthority {
            sandboxes_dir: sandboxes_dir.clone(),
            source_name: "src-sbx".into(),
            runtime_dir: runtime_dir.clone(),
            agent_sock: None,
            launch_base: Some(root_raw.clone()),
            tokio_handle: rt.handle().clone(),
            root_guest_name: Some("wda".into()),
            disks: Mutex::new(vec![
                UnkernelDiskSpec {
                    guest_name: "wda".into(),
                    path: root_raw.clone(),
                    format: "raw".into(),
                    readonly: false,
                    layers: vec![UnkernelDiskLayerSpec {
                        path: root_raw,
                        format: "raw".into(),
                    }],
                    unavailable: false,
                    size_bytes: None,
                    rebindable: true,
                },
                UnkernelDiskSpec {
                    guest_name: "wdb".into(),
                    path: owned_disk_raw.clone(),
                    format: "raw".into(),
                    readonly: false,
                    layers: vec![UnkernelDiskLayerSpec {
                        path: owned_disk_raw.clone(),
                        format: "raw".into(),
                    }],
                    unavailable: false,
                    size_bytes: None,
                    rebindable: true,
                },
            ]),
            owned_mounts: vec![("/data-disk".into(), "wdb".into())],
            owned_volumes: vec![
                UnkernelOwnedVolume {
                    mount_id: owned_dir_id.clone(),
                    mount: OwnedMountSnapshot::from_mount(&owned_dir_mount).unwrap(),
                    source: UnkernelOwnedVolumeSource::Directory {
                        host_path: owned_dir_host,
                    },
                },
                UnkernelOwnedVolume {
                    mount_id: owned_disk_id.clone(),
                    mount: OwnedMountSnapshot::from_mount(&owned_disk_mount).unwrap(),
                    source: UnkernelOwnedVolumeSource::Disk {
                        guest_name: "wdb".into(),
                        source_path: owned_disk_raw,
                        readonly: false,
                    },
                },
            ],
            external_disks: Mutex::new(Vec::new()),
            unmanaged_disks: Vec::new(),
            unavailable_disks: Vec::new(),
            generation: AtomicU64::new(0),
        };

        // Exercise the real freeze/thaw path with an agent that can withhold
        // writeback evidence, as older agents do for 9P.
        let workload = WorkloadControl::new();
        let guest = Arc::clone(&workload);
        let mut writes = guest.start();
        let expected_tag = owned_dir_id.clone();
        rt.spawn(async move {
            loop {
                let changed = guest.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                guest.park(false);
                tokio::select! {
                    _ = changed => continue,
                    write = writes.recv() => {
                        let Some(write) = write else { break };
                        let request = microsandbox_protocol::codec::decode_message_frame(&write.0).unwrap();
                        let response = match request.t {
                            MessageType::WorkloadFreeze => {
                                let freeze = request.payload::<WorkloadFreeze>().unwrap();
                                assert_eq!(freeze.external_mount_tags, [expected_tag.as_str()]);
                                let is_old_agent = freeze.attempt_id == "old-agent";
                                Message::with_payload(
                                    MessageType::WorkloadFrozen,
                                    request.id,
                                    &GuestFrozen {
                                        frozen: WorkloadFrozen {
                                            external_mounts_synced: !is_old_agent,
                                            attempt_id: freeze.attempt_id,
                                            guest_bulk_bytes_target: 0,
                                            input_credit: Default::default(),
                                        },
                                        frozen_resources: None,
                                        active_host_shares: (!is_old_agent)
                                            .then(ActiveHostShareRefs::default),
                                    },
                                )
                            }
                            MessageType::WorkloadThaw => Message::with_payload(
                                MessageType::WorkloadThawed, request.id, &WorkloadThawed {
                                    attempt_id: request.payload::<WorkloadThaw>().unwrap().attempt_id,
                                },
                            ),
                            _ => panic!("unexpected guest request"),
                        };
                        guest.reply(response.unwrap()).unwrap();
                    }
                }
            }
        });

        let handler = UnkernelControlHandler::new(
            1,
            2,
            256,
            512,
            Arc::new(AtomicU64::new(256 << 20)),
            "boot-owned-1".into(),
            checkpoints_dir,
            Some(worker_sock),
            Arc::new(AtomicU32::new(std::process::id())),
            None,
            Some(disk_auth),
            Some(Arc::clone(&workload)),
            Vec::new(),
            #[cfg(feature = "net")]
            None,
        );

        // 1. Disk checkpoint captures both owned directory + owned disk volumes.
        match handler
            .handle(
                ControlOperation::DiskCheckpointCreate(DiskCheckpointCreate {
                    retain_configuration: None,
                    retain_configuration_block_capacity: None,
                    retain_configuration_exec_limits: None,
                    retain_configuration_freeze_resources: None,
                    retain_configuration_storage: None,
                    guest_flush: Some(microsandbox_types::GuestFlush::Skip),
                    checkpoint_id: "owned-disk-cp".into(),
                }),
                2,
            )
            .framed
        {
            Reply::DiskCheckpoint(state) => {
                assert_eq!(state.owned_volumes.len(), 2);
                assert!(matches!(
                    state.owned_volumes[0].data,
                    OwnedVolumeData::Directory { .. }
                ));
                assert!(matches!(
                    state.owned_volumes[1].data,
                    OwnedVolumeData::Disk { .. }
                ));
                let opened =
                    OwnedDirectorySnapshot::open(&state.path.join("owned").join(&owned_dir_id))
                        .expect("owned directory snapshot should verify cleanly");
                assert_eq!(opened.payloads().len(), 1);
            }
            Reply::Error(err) => panic!("expected DiskCheckpoint, got error: {err:?}"),
            _ => panic!("expected DiskCheckpoint"),
        }

        // Reject the replacement before publication. The source journal and
        // directory must still describe exactly the previous writable chain.
        let journal = source_dir
            .join("owned-disks")
            .join(&owned_disk_id)
            .join("disk.json");
        let before = fs::read(&journal).unwrap();
        let files = || fs::read_dir(&owned_disk_dir).unwrap().count();
        let before_count = files();
        reject_owned.store(true, Ordering::Release);
        let failed = handler.handle_disk_checkpoint_create(DiskCheckpointCreate {
            checkpoint_id: "rejected".into(),
            guest_flush: Some(microsandbox_types::GuestFlush::Skip),
            retain_configuration: None,
            retain_configuration_block_capacity: None,
            retain_configuration_exec_limits: None,
            retain_configuration_freeze_resources: None,
            retain_configuration_storage: None,
        });
        assert!(matches!(failed.framed, Reply::Error(_)));
        assert!(!reject_owned.load(Ordering::Acquire));
        assert_eq!(fs::read(&journal).unwrap(), before);
        assert_eq!(files(), before_count);
        assert!(!source_dir.join("checkpoints/rejected").exists());

        let refused = handler.capture_live(
            handler.worker_control_sock.as_deref().unwrap(),
            "old-agent",
            dir.path(),
            Some(&dir.path().join("old-memory")),
            None,
            false,
        );
        assert!(refused.is_err_and(|err| err.contains("active-reference evidence")));
        assert!(!dir.path().join("old-memory").exists());
        assert!(!workload.gated());

        // 2. Full checkpoint captures both owned volumes in CheckpointManifest.
        match handler
            .handle(
                ControlOperation::CheckpointCreate(CheckpointCreate {
                    intent: CheckpointCaptureIntent::FullSnapshot,
                    retain_configuration: None,
                    retain_configuration_block_capacity: None,
                    retain_configuration_exec_limits: None,
                    retain_configuration_freeze_resources: None,
                    retain_configuration_storage: None,
                    guest_flush: None,
                    record_integrity: false,
                    checkpoint_id: "owned-full-cp".into(),
                }),
                2,
            )
            .framed
        {
            Reply::Checkpoint(res) => {
                let cp = res.checkpoint.expect("checkpoint state");
                let manifest: CheckpointManifest =
                    serde_json::from_slice(&fs::read(cp.path.join("checkpoint.json")).unwrap())
                        .unwrap();
                assert_eq!(manifest.owned_volumes.len(), 2);
                assert_eq!(manifest.disks.len(), 2); // root + owned disk
                let store = LocalObjectStore::open(&cp.path).unwrap();
                let root_bytes = fs::read(store.object_path(&manifest.disks[0])).unwrap();
                let root_manifest: DiskGenerationManifest =
                    serde_json::from_slice(&root_bytes).unwrap();
                assert!(
                    root_manifest
                        .layers
                        .iter()
                        .all(|layer| layer.integrity_root.is_none()),
                    "record_integrity: false must not hash root disk layers"
                );
            }
            Reply::Error(err) => panic!("expected Checkpoint, got error: {err:?}"),
            _ => panic!("expected Checkpoint"),
        }

        // Full checkpoint with `record_integrity: true` hashes every root disk layer.
        match handler
            .handle(
                ControlOperation::CheckpointCreate(CheckpointCreate {
                    intent: CheckpointCaptureIntent::FullSnapshot,
                    retain_configuration: None,
                    retain_configuration_block_capacity: None,
                    retain_configuration_exec_limits: None,
                    retain_configuration_freeze_resources: None,
                    retain_configuration_storage: None,
                    guest_flush: None,
                    record_integrity: true,
                    checkpoint_id: "owned-full-integrity".into(),
                }),
                2,
            )
            .framed
        {
            Reply::Checkpoint(res) => {
                let cp = res.checkpoint.expect("checkpoint state");
                let manifest: CheckpointManifest =
                    serde_json::from_slice(&fs::read(cp.path.join("checkpoint.json")).unwrap())
                        .unwrap();
                let store = LocalObjectStore::open(&cp.path).unwrap();
                let root_bytes = fs::read(store.object_path(&manifest.disks[0])).unwrap();
                let root_manifest: DiskGenerationManifest =
                    serde_json::from_slice(&root_bytes).unwrap();
                assert!(
                    root_manifest
                        .layers
                        .iter()
                        .all(|layer| layer.integrity_root.is_some()),
                    "record_integrity: true must record BLAKE3 integrity roots"
                );
            }
            Reply::Error(err) => panic!("expected Checkpoint, got error: {err:?}"),
            _ => panic!("expected Checkpoint"),
        }

        // A failed worker stage must leave the owned journal unchanged. A successful
        // retry must publish exactly the layers the next cold boot will reopen.
        let compact = || {
            handler.handle_disk_compact(DiskCompact {
                target: DiskCompactionTarget::Disk {
                    guest_path: "/data-disk".into(),
                },
                layers: None,
                dry_run: false,
            })
        };
        let before = fs::read(&journal).unwrap();
        reject_owned.store(true, Ordering::Release);
        assert!(matches!(compact().framed, Reply::Error(_)));
        assert_eq!(fs::read(&journal).unwrap(), before);

        assert!(
            matches!(compact().framed, Reply::DiskCompact(result) if result.output_layers == 2)
        );
        let chain = crate::checkpoint::load_runtime_owned_disk_chain(&runtime_dir, &owned_disk_id)
            .unwrap()
            .unwrap();
        assert_eq!(chain.layers.len(), 2);
        let disks = handler
            .disk_authority
            .as_ref()
            .unwrap()
            .disks
            .lock()
            .unwrap();
        assert!(
            chain
                .layers
                .iter()
                .zip(&disks[1].layers)
                .all(|(saved, live)| saved.path == live.path && saved.format == live.format)
        );
        drop(disks);

        // 3. Branch handoff captures both owned volumes in LocalBranchState.
        match handler
            .handle(
                ControlOperation::BranchCreate(BranchCreate {
                    branch_id: "branch-owned-1".into(),
                    child_name: "child-sbx".into(),
                    memory_cache_dir: cache_dir,
                    guest_flush: None,
                    record_integrity: false,
                }),
                2,
            )
            .framed
        {
            Reply::Branch(res) => {
                let branch: LocalBranchState =
                    serde_json::from_slice(&fs::read(res.path.join("branch.json")).unwrap())
                        .unwrap();
                assert_eq!(branch.owned_volumes.len(), 2);
                assert_eq!(branch.disks.len(), 2);
            }
            Reply::Error(err) => panic!("expected Branch, got error: {err:?}"),
            _ => panic!("expected Branch"),
        }

        assert_ne!(fs::read(&journal).unwrap(), before);
    }

    #[test]
    fn validate_safe_id_rejects_guest_invalid_attempt_ids() {
        assert!(UnkernelControlHandler::validate_safe_id("snap-1_ok", "checkpoint id").is_ok());
        assert!(
            UnkernelControlHandler::validate_safe_id(&"a".repeat(128), "checkpoint id").is_ok()
        );

        for bad in [
            "",
            "bad id",
            "bad\tid",
            "snap.1",
            "a/b",
            "a\\b",
            "..",
            "non-ascii-é",
            &"x".repeat(129),
        ] {
            assert!(
                UnkernelControlHandler::validate_safe_id(bad, "checkpoint id").is_err(),
                "expected invalid id: {bad:?}"
            );
        }
    }

    #[test]
    fn park_publishes_without_stopping_worker_and_duplicate_id_preserves_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let source_dir = dir.path().join("sandboxes/src");
        fs::create_dir_all(&source_dir).unwrap();
        let checkpoints_dir = source_dir.join("checkpoints");

        let sock_path = dir.path().join("worker.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let saw_stop = Arc::new(AtomicBool::new(false));
        let worker_saw_stop = Arc::clone(&saw_stop);
        let worker = std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut writer = stream;
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    let req: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
                    line.clear();
                    match req["op"].as_str() {
                        Some("flush_disks") => {
                            writeln!(writer, "{{\"ok\":true}}").unwrap();
                        }
                        Some("hold_snapshot") => {
                            if req["stop"].as_bool() == Some(true) {
                                worker_saw_stop.store(true, Ordering::Release);
                            }
                            let path = PathBuf::from(req["path"].as_str().unwrap());
                            fs::write(&path, b"parked-memory-image").unwrap();
                            writeln!(writer, "{{\"ok\":true,\"bytes\":19,\"held\":true}}").unwrap();
                            let mut decision = String::new();
                            let _ = reader.read_line(&mut decision);
                            writeln!(writer, "{{\"ok\":true,\"bytes\":19}}").unwrap();
                        }
                        _ => writeln!(writer, "{{\"ok\":true}}").unwrap(),
                    }
                }
            }
        });

        let handler = UnkernelControlHandler::new(
            1,
            1,
            256,
            256,
            Arc::new(AtomicU64::new(256 << 20)),
            "boot-park".into(),
            checkpoints_dir.clone(),
            Some(sock_path),
            Arc::new(AtomicU32::new(0)),
            None,
            None,
            None,
            Vec::new(),
            #[cfg(feature = "net")]
            None,
        );

        // 1. Park publishes `checkpoint.json` with `CaptureIntent::Park` and never asks the
        //    worker to stop mid-publication.
        let park_reply = handler
            .handle(
                ControlOperation::CheckpointCreate(CheckpointCreate {
                    checkpoint_id: "same-id".into(),
                    intent: CheckpointCaptureIntent::Park,
                    guest_flush: None,
                    record_integrity: false,
                    retain_configuration: None,
                    retain_configuration_block_capacity: None,
                    retain_configuration_exec_limits: None,
                    retain_configuration_freeze_resources: None,
                    retain_configuration_storage: None,
                }),
                1,
            )
            .framed;
        match park_reply {
            Reply::Checkpoint(res) => {
                let state = res.checkpoint.expect("published checkpoint");
                assert_eq!(state.checkpoint_id, "same-id");
            }
            Reply::Error(err) => panic!("expected Checkpoint reply, got error: {err:?}"),
            _ => panic!("expected Checkpoint reply"),
        }
        assert!(
            !saw_stop.load(Ordering::Acquire),
            "Park must not stop the worker before checkpoint publication completes"
        );
        let manifest_path = checkpoints_dir.join("same-id/checkpoint.json");
        let original_manifest = fs::read(&manifest_path).unwrap();
        let parsed: CheckpointManifest = serde_json::from_slice(&original_manifest).unwrap();
        assert_eq!(parsed.capture_intent, CaptureIntent::Park);

        // 2. A duplicate checkpoint ID must fail upfront without altering the published manifest.
        let dup_reply = handler
            .handle(
                ControlOperation::CheckpointCreate(CheckpointCreate {
                    checkpoint_id: "same-id".into(),
                    intent: CheckpointCaptureIntent::FullSnapshot,
                    guest_flush: None,
                    record_integrity: false,
                    retain_configuration: None,
                    retain_configuration_block_capacity: None,
                    retain_configuration_exec_limits: None,
                    retain_configuration_freeze_resources: None,
                    retain_configuration_storage: None,
                }),
                2,
            )
            .framed;
        match dup_reply {
            Reply::Error(err) => assert!(
                err.message.contains("already published"),
                "unexpected duplicate error: {}",
                err.message
            ),
            _ => panic!("expected duplicate Error reply"),
        }
        assert_eq!(
            fs::read(&manifest_path).unwrap(),
            original_manifest,
            "duplicate capture must not overwrite the published checkpoint manifest"
        );

        // 3. Invalid IDs (`snap.1`, empty, whitespace) and invalid retention flag combinations
        //    are rejected upfront before creating any checkpoint directory.
        for bad_id in ["snap.1", "", "   "] {
            let reply = handler
                .handle(
                    ControlOperation::CheckpointCreate(CheckpointCreate {
                        checkpoint_id: bad_id.into(),
                        intent: CheckpointCaptureIntent::FullSnapshot,
                        guest_flush: None,
                        record_integrity: false,
                        retain_configuration: None,
                        retain_configuration_block_capacity: None,
                        retain_configuration_exec_limits: None,
                        retain_configuration_freeze_resources: None,
                        retain_configuration_storage: None,
                    }),
                    3,
                )
                .framed;
            assert!(
                matches!(reply, Reply::Error(_)),
                "expected error for {bad_id:?}"
            );
        }
        assert_eq!(
            fs::read_dir(&checkpoints_dir).unwrap().count(),
            1,
            "invalid IDs must not create replacement checkpoint directories"
        );

        assert!(
            UnkernelControlHandler::parse_retention_request(
                Some(false),
                None,
                Some(true),
                None,
                None
            )
            .is_err()
        );
        assert!(
            UnkernelControlHandler::parse_retention_request(
                Some(true),
                Some(true),
                None,
                None,
                None
            )
            .is_err()
        );
        let opted_out =
            UnkernelControlHandler::parse_retention_request(None, None, None, None, None).unwrap();
        assert!(!opted_out.retain_configuration);

        drop(handler);
        drop(worker);
    }

    #[test]
    fn failed_thaw_preserves_published_checkpoint_and_populates_recovery_error() {
        use microsandbox_protocol::codec;
        use microsandbox_protocol::core::{
            CoreError, CoreErrorKind, Ready, WorkloadFailure, WorkloadFailureDisposition,
            WorkloadFreeze, WorkloadFrozen, WorkloadThaw, WorkloadTransportCredit,
        };
        use microsandbox_protocol::message::{Message, MessageType};
        use microsandbox_protocol::restore_transport::{
            ActiveHostShareRefs, GuestFrozen, GuestReady,
        };

        let dir = tempfile::tempdir().unwrap();
        let source_dir = dir.path().join("sandboxes/src");
        fs::create_dir_all(&source_dir).unwrap();
        let checkpoints_dir = source_dir.join("checkpoints");

        let sock_path = dir.path().join("worker.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let worker = std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut writer = stream;
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    let req: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
                    line.clear();
                    match req["op"].as_str() {
                        Some("flush_disks") => {
                            writeln!(writer, "{{\"ok\":true}}").unwrap();
                        }
                        Some("hold_snapshot") => {
                            let path = PathBuf::from(req["path"].as_str().unwrap());
                            fs::write(&path, b"published-memory-image").unwrap();
                            writeln!(writer, "{{\"ok\":true,\"bytes\":22,\"held\":true}}").unwrap();
                            let mut decision = String::new();
                            let _ = reader.read_line(&mut decision);
                            writeln!(writer, "{{\"ok\":true,\"bytes\":22}}").unwrap();
                        }
                        _ => writeln!(writer, "{{\"ok\":true}}").unwrap(),
                    }
                }
            }
        });

        let workload = WorkloadControl::new();
        workload.install_ready(
            9,
            GuestReady {
                applied_security_profile: None,
                restore_tcp_reset_version: None,
                freeze_resources_version: None,
                p9_resume_version: Some(1),
                private_exec_defaults: false,
                public: Ready::default(),
                init_observation: None,
            },
            false,
        );
        let rt = Runtime::new().unwrap();
        let mut rx = workload.start();
        let parker = Arc::clone(&workload);
        let park_task = rt.spawn(async move {
            loop {
                if parker.gated() {
                    parker.park(false);
                }
                parker.changed.notified().await;
            }
        });
        let workload_responder = Arc::clone(&workload);
        let responder = std::thread::spawn(move || {
            while let Some(frame) = rx.blocking_recv() {
                let msg = codec::decode_message_frame(&frame.0).unwrap();
                match msg.t {
                    MessageType::WorkloadFreeze => {
                        let attempt = msg.payload::<WorkloadFreeze>().unwrap().attempt_id;
                        workload_responder
                            .reply(
                                Message::with_payload(
                                    MessageType::WorkloadFrozen,
                                    msg.id,
                                    &GuestFrozen {
                                        frozen: WorkloadFrozen {
                                            attempt_id: attempt,
                                            guest_bulk_bytes_target: 0,
                                            input_credit: WorkloadTransportCredit::default(),
                                            external_mounts_synced: true,
                                        },
                                        frozen_resources: None,
                                        active_host_shares: Some(ActiveHostShareRefs::default()),
                                    },
                                )
                                .unwrap(),
                            )
                            .unwrap();
                    }
                    MessageType::WorkloadThaw => {
                        let attempt = msg.payload::<WorkloadThaw>().unwrap().attempt_id;
                        workload_responder
                            .reply(
                                Message::with_payload(
                                    MessageType::CoreError,
                                    msg.id,
                                    &CoreError {
                                        kind: CoreErrorKind::CapabilityUnavailable,
                                        message: "simulated post-publication thaw failure".into(),
                                        offending_type: Some(
                                            MessageType::WorkloadThaw.as_str().into(),
                                        ),
                                        init_failure: None,
                                        workload_failure: Some(WorkloadFailure {
                                            attempt_id: attempt,
                                            disposition:
                                                WorkloadFailureDisposition::RecoveryRequired,
                                        }),
                                    },
                                )
                                .unwrap(),
                            )
                            .unwrap();
                        break;
                    }
                    _ => {}
                }
            }
        });

        let disk_auth = UnkernelDiskAuthority {
            sandboxes_dir: dir.path().join("sandboxes"),
            source_name: "src".into(),
            runtime_dir: dir.path().join("runtime"),
            agent_sock: None,
            launch_base: None,
            tokio_handle: rt.handle().clone(),
            root_guest_name: None,
            disks: Mutex::new(Vec::new()),
            generation: AtomicU64::new(0),
            owned_volumes: Vec::new(),
            owned_mounts: Vec::new(),
            external_disks: Mutex::new(Vec::new()),
            unmanaged_disks: Vec::new(),
            unavailable_disks: Vec::new(),
        };

        let handler = UnkernelControlHandler::new(
            1,
            1,
            256,
            256,
            Arc::new(AtomicU64::new(256 << 20)),
            "boot-thaw-fail".into(),
            checkpoints_dir.clone(),
            Some(sock_path),
            Arc::new(AtomicU32::new(0)),
            None,
            Some(disk_auth),
            Some(Arc::clone(&workload)),
            Vec::new(),
            #[cfg(feature = "net")]
            None,
        );

        let response = handler.handle(
            ControlOperation::CheckpointCreate(CheckpointCreate {
                checkpoint_id: "snap-thaw-fail".into(),
                intent: CheckpointCaptureIntent::FullSnapshot,
                guest_flush: None,
                record_integrity: false,
                retain_configuration: None,
                retain_configuration_block_capacity: None,
                retain_configuration_exec_limits: None,
                retain_configuration_freeze_resources: None,
                retain_configuration_storage: None,
            }),
            1,
        );

        match response.framed {
            Reply::Checkpoint(res) => {
                let state = res
                    .checkpoint
                    .expect("published checkpoint must be preserved when thaw fails");
                assert_eq!(state.checkpoint_id, "snap-thaw-fail");
                let err = res
                    .recovery_error
                    .expect("recovery_error must be populated when thaw fails");
                assert!(err.contains("thaw"), "unexpected recovery_error: {err}");
            }
            Reply::Error(err) => {
                panic!("expected Reply::Checkpoint with recovery_error, got Reply::Error({err:?})")
            }
            _ => panic!("expected Reply::Checkpoint with recovery_error"),
        }
        assert!(!response.json.ok);
        assert!(
            response
                .json
                .error
                .as_deref()
                .is_some_and(|e| e.contains("thaw"))
        );
        assert!(
            checkpoints_dir
                .join("snap-thaw-fail/checkpoint.json")
                .is_file(),
            "published checkpoint.json must remain on disk"
        );

        park_task.abort();
        drop(handler);
        drop(workload);
        let _ = responder.join();
        drop(worker);
    }

    #[test]
    fn apply_pair_leaves_cpus_and_memory_unchanged_when_either_side_fails() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("worker.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let ops = Arc::new(Mutex::new(Vec::<(String, u64)>::new()));
        let worker_ops = Arc::clone(&ops);
        let worker = std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut writer = stream;
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    let req: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
                    line.clear();
                    match req["op"].as_str() {
                        Some("set_memory") => {
                            let mib = req["memory_mib"].as_u64().unwrap();
                            worker_ops.lock().unwrap().push(("set_memory".into(), mib));
                            if mib == 64 {
                                writeln!(
                                    writer,
                                    "{{\"ok\":false,\"error\":\"memory resize failed with errno -12 (current memory: 512 MiB)\",\"memory_mib\":512}}"
                                )
                                .unwrap();
                            } else {
                                writeln!(writer, "{{\"ok\":true,\"memory_mib\":{mib}}}").unwrap();
                            }
                        }
                        Some("set_cpus") => {
                            let cpus = req["cpus"].as_u64().unwrap();
                            worker_ops.lock().unwrap().push(("set_cpus".into(), cpus));
                            if cpus == 4 {
                                writeln!(
                                    writer,
                                    "{{\"ok\":false,\"error\":\"cpu hotplug failed with errno -16 (online CPUs: 2)\",\"cpus\":2}}"
                                )
                                .unwrap();
                            } else {
                                writeln!(writer, "{{\"ok\":true,\"cpus\":{cpus}}}").unwrap();
                            }
                        }
                        _ => writeln!(writer, "{{\"ok\":true}}").unwrap(),
                    }
                }
            }
        });

        let shared_limit = Arc::new(AtomicU64::new(512 << 20));
        let handler = UnkernelControlHandler::new(
            2,
            4,
            512,
            768,
            Arc::clone(&shared_limit),
            "boot-pair".into(),
            dir.path().join("checkpoints"),
            Some(sock_path),
            Arc::new(AtomicU32::new(0)),
            None,
            None,
            None,
            Vec::new(),
            #[cfg(feature = "net")]
            None,
        );

        // 1. Memory shrink fails -> CPUs are never touched.
        let err = handler
            .handle_resize(ResizeRequest::ApplyPair {
                runtime_boot_id: "boot-pair".into(),
                online: 3,
                total_mib: 64,
            })
            .unwrap_err();
        assert!(err.message.contains("-12"));
        assert_eq!(handler.cpu_state().requested_online, 2);
        assert_eq!(handler.memory_state().target_mib, 512);
        assert_eq!(shared_limit.load(Ordering::Acquire), 512 << 20);
        assert_eq!(*ops.lock().unwrap(), vec![("set_memory".into(), 64)]);

        // 2. Memory grow + CPU failure -> CPUs run first so memory is never touched.
        ops.lock().unwrap().clear();
        let err = handler
            .handle_resize(ResizeRequest::ApplyPair {
                runtime_boot_id: "boot-pair".into(),
                online: 4,
                total_mib: 640,
            })
            .unwrap_err();
        assert!(err.message.contains("-16"));
        assert_eq!(handler.cpu_state().requested_online, 2);
        assert_eq!(handler.memory_state().target_mib, 512);
        assert_eq!(shared_limit.load(Ordering::Acquire), 512 << 20);
        assert_eq!(*ops.lock().unwrap(), vec![("set_cpus".into(), 4)]);

        // 3. Memory shrink succeeds + CPU fails -> memory deflates back up to 512 MiB.
        ops.lock().unwrap().clear();
        let err = handler
            .handle_resize(ResizeRequest::ApplyPair {
                runtime_boot_id: "boot-pair".into(),
                online: 4,
                total_mib: 256,
            })
            .unwrap_err();
        assert!(err.message.contains("-16"));
        assert_eq!(handler.cpu_state().requested_online, 2);
        assert_eq!(handler.memory_state().target_mib, 512);
        assert_eq!(handler.memory_state().current_mib, 512);
        assert_eq!(shared_limit.load(Ordering::Acquire), 512 << 20);
        assert_eq!(
            *ops.lock().unwrap(),
            vec![
                ("set_memory".into(), 256),
                ("set_cpus".into(), 4),
                ("set_memory".into(), 512),
            ]
        );

        // 4. Restored/forked initial live capacity separates requested target from actual memory.
        handler.set_initial_live_capacity(2, Some(2), 128, Some(141));
        assert_eq!(handler.memory_state().target_mib, 128);
        assert_eq!(handler.memory_state().current_mib, 141);
        assert_eq!(shared_limit.load(Ordering::Acquire), 141 << 20);
        handler.set_initial_live_capacity(2, None, 512, None);

        // 5. A rejected resize that reports a different actual capacity (e.g. boot balloon
        //    shortfall) updates actual/metrics state while preserving requested `target_mib`.
        let dir2 = tempfile::tempdir().unwrap();
        let sock2 = dir2.path().join("worker2.sock");
        let listener2 = UnixListener::bind(&sock2).unwrap();
        let worker2 = std::thread::spawn(move || {
            for stream in listener2.incoming().flatten() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut writer = stream;
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    line.clear();
                    writeln!(
                        writer,
                        "{{\"ok\":false,\"error\":\"boot floor shortfall\",\"memory_mib\":85}}"
                    )
                    .unwrap();
                }
            }
        });
        let limit2 = Arc::new(AtomicU64::new(64 << 20));
        let handler2 = UnkernelControlHandler::new(
            2,
            4,
            64,
            768,
            Arc::clone(&limit2),
            "boot-partial".into(),
            dir2.path().join("checkpoints"),
            Some(sock2),
            Arc::new(AtomicU32::new(0)),
            None,
            None,
            None,
            Vec::new(),
            #[cfg(feature = "net")]
            None,
        );
        let err = handler2.apply_memory_target(65).unwrap_err();
        assert!(err.contains("boot floor shortfall"));
        assert_eq!(handler2.memory_state().target_mib, 64);
        assert_eq!(handler2.memory_state().current_mib, 85);
        assert_eq!(limit2.load(Ordering::Acquire), 85 << 20);

        drop(handler2);
        drop(worker2);
        drop(handler);
        drop(worker);
    }

    #[test]
    fn full_checkpoint_captures_managed_external_disk_and_refuses_unmanaged_or_unavailable() {
        let dir = tempfile::tempdir().unwrap();
        let sandboxes_dir = dir.path().join("sandboxes");
        let source_dir = sandboxes_dir.join("src-ext");
        let runtime_dir = source_dir.join("runtime");
        let checkpoints_dir = source_dir.join("checkpoints");
        fs::create_dir_all(&runtime_dir).unwrap();
        fs::create_dir_all(&checkpoints_dir).unwrap();

        let root_disk = source_dir.join("upper.ext4");
        let ext_disk = source_dir.join("named_vol.ext4");
        fs::write(&root_disk, vec![0xAAu8; 8192]).unwrap();
        fs::write(&ext_disk, vec![0xBBu8; 16384]).unwrap();

        let metadata = fs::metadata(&ext_disk).unwrap();
        let identity = [metadata.dev().to_string(), metadata.ino().to_string()];
        let mismatch = Arc::new(AtomicBool::new(true));
        let worker_mismatch = mismatch.clone();
        let worker_sock = dir.path().join("worker.sock");
        let listener = UnixListener::bind(&worker_sock).unwrap();
        let worker = std::thread::spawn(move || {
            let mut decisions = Vec::new();
            for stream in listener.incoming().flatten() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut writer = stream;
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                match req["op"].as_str().unwrap_or("") {
                    "flush_disks" => {
                        let _ = writeln!(
                            writer,
                            r#"{{"ok":true,"sizes":{{"wdb":8192,"wdc":16384}},"cpus":1,"memory_mib":256}}"#
                        );
                    }
                    "hold_snapshot" => {
                        let dest = PathBuf::from(req["path"].as_str().unwrap());
                        fs::write(&dest, b"wasm-memory").unwrap();
                        let opened = if worker_mismatch.load(Ordering::Acquire) {
                            ["wrong".into(), "inode".into()]
                        } else {
                            identity.clone()
                        };
                        let reply = serde_json::json!({
                            "ok": true, "bytes": 11, "held": true,
                            "disk_sizes": {"wdb": 8192, "wdc": 16384},
                            "disk_identities": {"wdc": opened},
                        });
                        let _ = writeln!(writer, "{reply}");
                        decisions.push(std::thread::spawn(move || {
                            let mut action = String::new();
                            let _ = reader.read_line(&mut action);
                            let _ = writeln!(writer, r#"{{"ok":true}}"#);
                        }));
                    }
                    "stage_disk" => {
                        let _ = writeln!(writer, r#"{{"ok":true,"held":true,"size":8192}}"#);
                        decisions.push(std::thread::spawn(move || {
                            let mut action = String::new();
                            let _ = reader.read_line(&mut action);
                            let _ = writeln!(writer, r#"{{"ok":true}}"#);
                        }));
                    }
                    other => {
                        let _ = writeln!(writer, r#"{{"ok":false,"error":"unexpected {other}"}}"#);
                    }
                }
            }
            for decision in decisions {
                decision.join().unwrap();
            }
        });

        let rt = Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let workload = WorkloadControl::new();
        let guest = Arc::clone(&workload);
        let mut writes = guest.start();
        let seen_selectors = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
        let seen_clone = Arc::clone(&seen_selectors);
        rt.spawn(async move {
            loop {
                let changed = guest.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                guest.park(false);
                tokio::select! {
                    _ = changed => continue,
                    write = writes.recv() => {
                        let Some(write) = write else { break };
                        let req = microsandbox_protocol::codec::decode_message_frame(&write.0).unwrap();
                        let reply = match req.t {
                            MessageType::WorkloadFreeze => {
                                let freeze = req.payload::<WorkloadFreeze>().unwrap();
                                seen_clone.lock().unwrap().push(freeze.external_mount_tags.clone());
                                Message::with_payload(
                                    MessageType::WorkloadFrozen,
                                    req.id,
                                    &GuestFrozen {
                                        frozen: WorkloadFrozen {
                                            external_mounts_synced: true,
                                            attempt_id: freeze.attempt_id,
                                            guest_bulk_bytes_target: 0,
                                            input_credit: Default::default(),
                                        },
                                        frozen_resources: None,
                                        active_host_shares: Some(ActiveHostShareRefs::default()),
                                    },
                                )
                            }
                            MessageType::WorkloadThaw => Message::with_payload(
                                MessageType::WorkloadThawed,
                                req.id,
                                &WorkloadThawed {
                                    attempt_id: req.payload::<WorkloadThaw>().unwrap().attempt_id,
                                },
                            ),
                            _ => panic!("unexpected message"),
                        };
                        guest.reply(reply.unwrap()).unwrap();
                    }
                }
            }
        });

        let ext_spec = DiskMountSpec {
            id: "named_vol".into(),
            host: ext_disk.clone(),
            layers: Vec::new(),
            guest: "/mnt/data".into(),
            format: DiskImageFormat::Raw,
            fstype: Some("ext4".into()),
            readonly: false,
            snapshot_owned: true,
            lifecycle_owned: false,
        };
        let ext_bootstrap = GuestBootstrap {
            disk_mounts: vec![BootstrapDiskMount {
                id: "named_vol".into(),
                guest_path: "/mnt/data".into(),
                fstype: Some("ext4".into()),
                flags: BootstrapMountFlags::default(),
            }],
            ..GuestBootstrap::default()
        };
        let opened = RuntimeOwnedAdditionalDisk::open_independent(
            std::slice::from_ref(&ext_spec),
            &ext_bootstrap,
        )
        .unwrap();
        assert_eq!(opened.len(), 1);
        let (_, provider) = opened.into_iter().next().unwrap();

        let disk_auth = UnkernelDiskAuthority {
            sandboxes_dir: sandboxes_dir.clone(),
            source_name: "src-ext".into(),
            runtime_dir: runtime_dir.clone(),
            agent_sock: None,
            launch_base: Some(root_disk.clone()),
            tokio_handle: rt.handle().clone(),
            root_guest_name: Some("wdb".into()),
            disks: Mutex::new(vec![
                UnkernelDiskSpec {
                    guest_name: "wdb".into(),
                    path: root_disk.clone(),
                    format: "raw".into(),
                    readonly: false,
                    layers: vec![UnkernelDiskLayerSpec {
                        path: root_disk.clone(),
                        format: "raw".into(),
                    }],
                    unavailable: false,
                    size_bytes: None,
                    rebindable: true,
                },
                UnkernelDiskSpec {
                    guest_name: "wdc".into(),
                    path: ext_disk.clone(),
                    format: "raw".into(),
                    readonly: false,
                    layers: vec![UnkernelDiskLayerSpec {
                        path: ext_disk,
                        format: "raw".into(),
                    }],
                    unavailable: false,
                    size_bytes: None,
                    rebindable: false,
                },
            ]),
            owned_mounts: Vec::new(),
            owned_volumes: Vec::new(),
            external_disks: Mutex::new(vec![UnkernelExternalDisk {
                guest_name: "wdc".into(),
                guest_path: "/mnt/data".into(),
                mount_flags: BootstrapMountFlags::default(),
                provider,
            }]),
            unmanaged_disks: Vec::new(),
            unavailable_disks: Vec::new(),
            generation: AtomicU64::new(0),
        };

        let handler = UnkernelControlHandler::new(
            1,
            2,
            256,
            512,
            Arc::new(AtomicU64::new(256 << 20)),
            "boot-ext-1".into(),
            checkpoints_dir.clone(),
            Some(worker_sock.clone()),
            Arc::new(AtomicU32::new(std::process::id())),
            None,
            Some(disk_auth),
            Some(Arc::clone(&workload)),
            Vec::new(),
            #[cfg(feature = "net")]
            None,
        );

        let capture = |id: &str| {
            handler
                .handle(
                    ControlOperation::CheckpointCreate(CheckpointCreate {
                        intent: CheckpointCaptureIntent::FullSnapshot,
                        retain_configuration: None,
                        retain_configuration_block_capacity: None,
                        retain_configuration_exec_limits: None,
                        retain_configuration_freeze_resources: None,
                        retain_configuration_storage: None,
                        guest_flush: Some(microsandbox_types::GuestFlush::Required),
                        record_integrity: true,
                        checkpoint_id: id.into(),
                    }),
                    1,
                )
                .framed
        };

        // Equal capacities cannot authorize copying a different file from the worker's.
        assert!(
            matches!(capture("wrong-inode"), Reply::Error(err) if err.message.contains("identity"))
        );
        assert!(!checkpoints_dir.join("wrong-inode").exists());
        mismatch.store(false, Ordering::Release);

        // Full capture preserves integrity, topology and required writeback.
        match capture("ext-full-cp") {
            Reply::Checkpoint(res) => {
                let cp = res.checkpoint.expect("checkpoint state");
                let manifest: CheckpointManifest =
                    serde_json::from_slice(&fs::read(cp.path.join("checkpoint.json")).unwrap())
                        .unwrap();
                let store = LocalObjectStore::open(&cp.path).unwrap();
                let disk_manifests: Vec<DiskGenerationManifest> = manifest
                    .disks
                    .iter()
                    .map(|id| {
                        serde_json::from_slice(&fs::read(store.object_path(id)).unwrap()).unwrap()
                    })
                    .collect();
                let ext_entry = disk_manifests
                    .iter()
                    .find(|d| d.device_id == "named_vol")
                    .expect("external disk manifest entry");
                assert_eq!(ext_entry.layers[0].virtual_size, 16384);
                assert!(
                    ext_entry
                        .layers
                        .iter()
                        .all(|layer| layer.integrity_root.is_some())
                );
                assert!(manifest.resources.iter().any(|r| {
                    r.id == "block:named_vol"
                        && r.binding.get("managed_disk").map(String::as_str) == Some("true")
                        && r.binding.get("guest_path").map(String::as_str) == Some("/mnt/data")
                        && !r.binding.contains_key("lifecycle_owned")
                }));
                let exec: UnkernelCheckpointManifest = serde_json::from_slice(
                    &fs::read(store.object_path(&manifest.execution_state)).unwrap(),
                )
                .unwrap();
                assert_eq!(exec.version, 1);
                assert_eq!(exec.disks.len(), 1);
                assert_eq!(exec.disks[0].device_id, "named_vol");
                assert_eq!(exec.disks[0].guest_name, "wdc");
                assert_eq!(exec.disks[0].capacity_bytes, 16384);
                assert!(!exec.disks[0].lifecycle_owned);
            }
            Reply::Error(err) => panic!("expected full checkpoint reply, got error: {err:?}"),
            _ => panic!("expected full checkpoint reply"),
        }
        assert!(
            seen_selectors
                .lock()
                .unwrap()
                .last()
                .unwrap()
                .contains(&"path:/mnt/data".to_string())
        );

        // 2. Disk-only checkpoint excludes the independent external disk and does not flush it.
        match handler
            .handle(
                ControlOperation::DiskCheckpointCreate(DiskCheckpointCreate {
                    retain_configuration: None,
                    retain_configuration_block_capacity: None,
                    retain_configuration_exec_limits: None,
                    retain_configuration_freeze_resources: None,
                    retain_configuration_storage: None,
                    guest_flush: Some(microsandbox_types::GuestFlush::Required),
                    checkpoint_id: "ext-disk-cp".into(),
                }),
                2,
            )
            .framed
        {
            Reply::DiskCheckpoint(state) => {
                let dm: DiskGenerationManifest = serde_json::from_slice(
                    &fs::read(state.path.join("disk-generation.json")).unwrap(),
                )
                .unwrap();
                assert_ne!(dm.device_id, "named_vol");
            }
            Reply::Error(err) => panic!("expected disk-only checkpoint reply, got error: {err:?}"),
            _ => panic!("expected disk-only checkpoint reply"),
        }
        assert!(
            !seen_selectors
                .lock()
                .unwrap()
                .last()
                .unwrap()
                .contains(&"path:/mnt/data".to_string()),
            "disk-only required flush must not include independent external disks"
        );

        // 3. Unmanaged (--mount-disk) and unavailable restored disks refuse full capture before freeze.
        for (unmanaged, unavailable, expected) in [
            (
                vec!["raw_img".into()],
                Vec::new(),
                "do not have immutable snapshot providers",
            ),
            (Vec::new(), vec!["/mnt/missing".into()], "lack host backing"),
        ] {
            let blocked_auth = UnkernelDiskAuthority {
                sandboxes_dir: sandboxes_dir.clone(),
                source_name: "src-ext".into(),
                runtime_dir: runtime_dir.clone(),
                agent_sock: None,
                launch_base: Some(root_disk.clone()),
                tokio_handle: rt.handle().clone(),
                root_guest_name: Some("wdb".into()),
                disks: Mutex::new(vec![UnkernelDiskSpec {
                    guest_name: "wdb".into(),
                    path: root_disk.clone(),
                    format: "raw".into(),
                    readonly: false,
                    layers: vec![UnkernelDiskLayerSpec {
                        path: root_disk.clone(),
                        format: "raw".into(),
                    }],
                    unavailable: false,
                    size_bytes: None,
                    rebindable: true,
                }]),
                owned_mounts: Vec::new(),
                owned_volumes: Vec::new(),
                external_disks: Mutex::new(Vec::new()),
                unmanaged_disks: unmanaged,
                unavailable_disks: unavailable,
                generation: AtomicU64::new(0),
            };
            let blocked = UnkernelControlHandler::new(
                1,
                2,
                256,
                512,
                Arc::new(AtomicU64::new(256 << 20)),
                "boot-blocked".into(),
                checkpoints_dir.clone(),
                Some(worker_sock.clone()),
                Arc::new(AtomicU32::new(std::process::id())),
                None,
                Some(blocked_auth),
                Some(Arc::clone(&workload)),
                Vec::new(),
                #[cfg(feature = "net")]
                None,
            );
            if expected == "lack host backing" {
                assert!(
                    blocked
                        .freeze_guest("required-pause", true, false)
                        .is_err_and(|err| err.contains("unavailable external disk"))
                );
            }
            let freezes_before = seen_selectors.lock().unwrap().len();
            match blocked
                .handle(
                    ControlOperation::CheckpointCreate(CheckpointCreate {
                        intent: CheckpointCaptureIntent::FullSnapshot,
                        retain_configuration: None,
                        retain_configuration_block_capacity: None,
                        retain_configuration_exec_limits: None,
                        retain_configuration_freeze_resources: None,
                        retain_configuration_storage: None,
                        guest_flush: None,
                        record_integrity: false,
                        checkpoint_id: "blocked-cp".into(),
                    }),
                    3,
                )
                .framed
            {
                Reply::Error(err) => assert!(
                    err.message.contains(expected),
                    "expected `{expected}`, got `{}`",
                    err.message
                ),
                _ => panic!("expected refusal"),
            }
            assert_eq!(
                seen_selectors.lock().unwrap().len(),
                freezes_before,
                "ineligible disk must fail before freezing guest"
            );
        }

        drop(handler);
        drop(UnixStream::connect(&worker_sock).unwrap());
        worker.join().unwrap();
    }
}
