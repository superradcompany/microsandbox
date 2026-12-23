//! Core control handler state, configuration, and [`Handler`] dispatch for `unkernel` sandboxes.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use microsandbox_db::DbWriteConnection;
use microsandbox_image::checkpoint::{ResourceDescriptor, ResourceTreatment};
use microsandbox_image::snapshot::OwnedMountSnapshot;
#[cfg(feature = "net")]
use microsandbox_network::secrets::handle::SecretsHandle;
use microsandbox_protocol::bootstrap::{BootstrapDirMount, BootstrapMountFlags};
use microsandbox_protocol::control::{
    BranchCreate, ControlError, ControlOperation, ControlRequest, JsonControlResponse,
    RuntimeCapabilities,
};
use microsandbox_protocol::core::Ready;
use microsandbox_protocol::resize::{ResizeOperation, ResizeRequest, ResizeResponse, ResizeTarget};
use microsandbox_protocol::restore_transport::ActiveHostShareRefs;
use microsandbox_types::ExecLimits;
use serde_json::{Value, json};
use tokio::runtime::Handle;

use crate::backend::{UnkernelDiskSpec, WorkerControlClient};
use crate::checkpoint::RuntimeOwnedAdditionalDisk;
use crate::retention::{MountedStorageEvidence, RetentionJournal};
use crate::runner::control::handler::{Handler, Reply, Response};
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
    /// Unmanaged external disk attachments or unsupported formats that may run
    /// normally but must refuse full capture and branch.
    pub(crate) unmanaged_disks: Vec<String>,
    /// Unavailable external disks restored under `ExternalMountRestorePolicy::Relaxed`
    /// that must refuse subsequent full capture and branch.
    pub(crate) unavailable_disks: Vec<String>,
    pub(crate) generation: AtomicU64,
}

/// Complete initialization parameters for [`UnkernelControlHandler`].
pub(crate) struct UnkernelControlConfig {
    pub(crate) boot_vcpus: u8,
    pub(crate) max_vcpus: u8,
    pub(crate) target_vcpus: u8,
    pub(crate) actual_vcpus: u8,
    pub(crate) boot_memory_mib: u32,
    pub(crate) max_memory_mib: u32,
    pub(crate) target_memory_mib: u32,
    pub(crate) actual_memory_mib: u32,
    pub(crate) shared_memory_limit_bytes: Arc<AtomicU64>,
    pub(crate) runtime_boot_id: String,
    pub(crate) checkpoints_dir: PathBuf,
    pub(crate) worker_control_sock: Option<PathBuf>,
    pub(crate) worker_pid: Arc<AtomicU32>,
    pub(crate) capture_authority: Option<UnkernelCaptureAuthority>,
    pub(crate) disk_authority: Option<UnkernelDiskAuthority>,
    pub(crate) workload_control: Option<Arc<WorkloadControl>>,
    pub(crate) branch_resources: Vec<ResourceDescriptor>,
    #[cfg(feature = "net")]
    pub(crate) secrets: Option<SecretsHandle>,
}

#[derive(Default)]
pub(super) struct ResizeHistory {
    pub(super) next_generation: u64,
    pub(super) operations: VecDeque<ResizeOperation>,
    pub(super) latest_cpu: Option<ResizeOperation>,
    pub(super) latest_memory: Option<ResizeOperation>,
}

pub(super) struct GuestFreeze {
    pub(super) attempt: String,
    pub(super) gate: Option<InputGate>,
    pub(super) synced: bool,
    pub(super) writeback: bool,
    pub(super) active_host_shares: Option<ActiveHostShareRefs>,
}

/// Host-only control handler for an `unkernel` sandbox process.
pub(crate) struct UnkernelControlHandler {
    pub(super) boot_vcpus: u8,
    pub(super) max_vcpus: u8,
    pub(super) target_vcpus: AtomicU8,
    pub(super) actual_vcpus: AtomicU8,
    pub(super) boot_memory_mib: u32,
    pub(super) max_memory_mib: u32,
    pub(super) target_memory_mib: AtomicU32,
    pub(super) actual_memory_mib: AtomicU32,
    pub(super) shared_memory_limit_bytes: Arc<AtomicU64>,
    pub(super) runtime_boot_id: String,
    pub(super) resize_history: Mutex<ResizeHistory>,
    pub(super) checkpoints_dir: PathBuf,
    pub(super) worker_client: Option<WorkerControlClient>,
    #[cfg_attr(not(any(unix, windows)), allow(dead_code))]
    pub(super) worker_pid: Arc<AtomicU32>,
    pub(super) paused: Mutex<Option<GuestFreeze>>,
    pub(super) capture_authority: Option<UnkernelCaptureAuthority>,
    pub(super) disk_authority: Option<UnkernelDiskAuthority>,
    pub(super) workload_control: Option<Arc<WorkloadControl>>,
    pub(super) branch_resources: Vec<ResourceDescriptor>,
    pub(super) captured_agent_ready: Mutex<Option<String>>,
    #[cfg(feature = "net")]
    pub(super) secrets: Option<SecretsHandle>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl UnkernelControlHandler {
    /// Construct a fully initialized control handler for an `unkernel` sandbox.
    pub(crate) fn new(config: UnkernelControlConfig) -> Self {
        let target_vcpus = if config.target_vcpus > 0 {
            config.target_vcpus
        } else {
            config.boot_vcpus
        };
        let actual_vcpus = if config.actual_vcpus > 0 {
            config.actual_vcpus
        } else {
            target_vcpus
        };
        let target_memory_mib = if config.target_memory_mib > 0 {
            config.target_memory_mib
        } else {
            config.boot_memory_mib
        };
        let actual_memory_mib = if config.actual_memory_mib > 0 {
            config.actual_memory_mib
        } else {
            target_memory_mib
        };

        let effective_max_vcpus = config
            .max_vcpus
            .max(config.boot_vcpus)
            .max(target_vcpus)
            .max(actual_vcpus);
        let effective_max_memory_mib = config
            .max_memory_mib
            .max(config.boot_memory_mib)
            .max(target_memory_mib)
            .max(actual_memory_mib);

        config.shared_memory_limit_bytes.store(
            u64::from(actual_memory_mib).saturating_mul(1024 * 1024),
            Ordering::Release,
        );

        Self {
            boot_vcpus: config.boot_vcpus,
            max_vcpus: effective_max_vcpus,
            target_vcpus: AtomicU8::new(target_vcpus),
            actual_vcpus: AtomicU8::new(actual_vcpus),
            boot_memory_mib: config.boot_memory_mib,
            max_memory_mib: effective_max_memory_mib,
            target_memory_mib: AtomicU32::new(target_memory_mib),
            actual_memory_mib: AtomicU32::new(actual_memory_mib),
            shared_memory_limit_bytes: config.shared_memory_limit_bytes,
            runtime_boot_id: config.runtime_boot_id,
            resize_history: Mutex::new(ResizeHistory::default()),
            checkpoints_dir: config.checkpoints_dir,
            worker_client: config.worker_control_sock.map(WorkerControlClient::new),
            worker_pid: config.worker_pid,
            paused: Mutex::new(None),
            capture_authority: config.capture_authority,
            disk_authority: config.disk_authority,
            workload_control: config.workload_control,
            branch_resources: config.branch_resources,
            captured_agent_ready: Mutex::new(None),
            #[cfg(feature = "net")]
            secrets: config.secrets,
        }
    }

    /// Reconcile observed actual online vCPUs and effective guest memory reported
    /// by the worker without overwriting the requested target capacities.
    pub(crate) fn sync_actual_capacity(
        &self,
        actual_cpus: Option<u32>,
        actual_memory_mib: Option<u64>,
    ) {
        if let Some(cpus) = actual_cpus.and_then(|v| u8::try_from(v).ok())
            && cpus >= 1
            && cpus <= self.max_vcpus
        {
            self.actual_vcpus.store(cpus, Ordering::Release);
        }
        if let Some(mib) = actual_memory_mib.and_then(|v| u32::try_from(v).ok())
            && mib >= 1
            && mib <= self.max_memory_mib
        {
            self.actual_memory_mib.store(mib, Ordering::Release);
            self.shared_memory_limit_bytes.store(
                u64::from(mib).saturating_mul(1024 * 1024),
                Ordering::Release,
            );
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

    pub(super) fn current_vcpus(&self) -> u8 {
        self.target_vcpus.load(Ordering::Acquire)
    }

    pub(super) fn actual_vcpus_u8(&self) -> u8 {
        self.actual_vcpus.load(Ordering::Acquire)
    }

    pub(super) fn current_memory_mib(&self) -> u32 {
        self.target_memory_mib.load(Ordering::Acquire)
    }

    pub(super) fn actual_memory_mib_u32(&self) -> u32 {
        self.actual_memory_mib.load(Ordering::Acquire)
    }

    pub(super) fn has_unavailable_mount(&self) -> bool {
        self.branch_resources.iter().any(|resource| {
            resource
                .binding
                .get("unavailable")
                .is_some_and(|value| value == "true")
        })
    }

    pub(super) fn captured_resources(
        &self,
        available_mounts_synced: bool,
    ) -> Vec<ResourceDescriptor> {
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

    pub(super) fn runtime_capabilities(&self) -> RuntimeCapabilities {
        let capture_enabled = self.capture_authority.is_some();
        let disk_ops_enabled = self.worker_client.is_some() && self.disk_authority.is_some();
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
            branch_create: self.worker_client.is_some(),
            branch_memfd: false,
            pause_resume: cfg!(any(unix, windows)),
            disk_compact: disk_ops_enabled,
            disk_compact_owned: disk_ops_enabled,
            cpu_resize: true,
            memory_resize: true,
            secrets_update: self.secrets_update_supported(),
            checkpoint_create: self.worker_client.is_some(),
            disk_checkpoint_create: disk_ops_enabled,
        }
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
                    crate::runner::control::handler::apply_secret_changes(
                        self.secrets.as_ref(),
                        changes,
                    )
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
        self.handle_resize_request(request)
    }

    fn handle_json(&self, value: Value) -> Vec<u8> {
        // Advertise the full `RuntimeCapabilities` inventory alongside
        // `control_protocols: ["json", "cbor"]` on JSON discovery so
        // `ControlConnection::establish` unlocks framed CBOR gen-2 operations
        // (live snapshots, checkpoints, branches, pause/resume, compaction, resize).
        if value.get("op").and_then(Value::as_str) == Some("capabilities") {
            let payload = json!({
                "ok": true,
                "capabilities": self.runtime_capabilities(),
                "control_protocols": ["json", "cbor"],
            });
            let mut bytes = serde_json::to_vec(&payload).unwrap_or_default();
            bytes.push(b'\n');
            return bytes;
        }

        if matches!(
            value.get("op").and_then(Value::as_str),
            Some("branch_create" | "branch_create_memfd")
        ) {
            let payload = match serde_json::from_value::<BranchCreate>(value) {
                Ok(request) => match self.handle_branch_create(request).framed {
                    Reply::Branch(res) => json!({
                        "ok": true,
                        "branch": res.path,
                    }),
                    Reply::Error(err) => json!({
                        "ok": false,
                        "error": err.message,
                    }),
                    _ => json!({
                        "ok": false,
                        "error": "unexpected branch control reply",
                    }),
                },
                Err(err) => json!({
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
