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

use std::fs;
use std::path::PathBuf;

use microsandbox_protocol::AGENT_BACKEND_UNKERNEL;
use microsandbox_protocol::control::*;

use super::handler::{Handler, Reply, Response};
use crate::backend::{
    UNKERNEL_CHECKPOINT_MANIFEST, UNKERNEL_CHECKPOINT_MEMORY, UnkernelBackend,
    UnkernelCheckpointManifest,
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Host-only control handler for an `unkernel` sandbox process.
pub(crate) struct UnkernelControlHandler {
    vcpus: u8,
    memory_mib: u32,
    checkpoints_dir: PathBuf,
    worker_control_sock: Option<PathBuf>,
    #[cfg(feature = "net")]
    secrets: Option<microsandbox_network::secrets::handle::SecretsHandle>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl UnkernelControlHandler {
    /// Construct a control handler for an `unkernel` sandbox.
    pub(crate) fn new(
        vcpus: u8,
        memory_mib: u32,
        checkpoints_dir: PathBuf,
        worker_control_sock: Option<PathBuf>,
        #[cfg(feature = "net")] secrets: Option<
            microsandbox_network::secrets::handle::SecretsHandle,
        >,
    ) -> Self {
        Self {
            vcpus,
            memory_mib,
            checkpoints_dir,
            worker_control_sock,
            #[cfg(feature = "net")]
            secrets,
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

    fn runtime_capabilities(&self) -> RuntimeCapabilities {
        RuntimeCapabilities {
            resize_operations: false,
            configuration_capture: false,
            configuration_block_capacity: false,
            configuration_exec_limits: false,
            configuration_freeze_resources: false,
            configuration_storage: false,
            root_disk_grow: false,
            guest_flush_policy: false,
            optional_disk_integrity: false,
            branch_create: false,
            branch_memfd: false,
            pause_resume: false,
            disk_compact: false,
            disk_compact_owned: false,
            cpu_resize: false,
            memory_resize: false,
            secrets_update: self.secrets_update_supported(),
            checkpoint_create: self.worker_control_sock.is_some(),
            disk_checkpoint_create: false,
        }
    }

    fn memory_state(&self) -> MemoryState {
        let mib = u64::from(self.memory_mib);
        MemoryState {
            boot_mib: mib,
            target_mib: mib,
            current_mib: mib,
            max_mib: mib,
        }
    }

    fn cpu_state(&self) -> CpuState {
        let cpus = u32::from(self.vcpus);
        CpuState {
            possible: cpus,
            requested_online: cpus,
            actual_online: cpus,
            enforced: cpus,
        }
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

        if checkpoint_id.is_empty()
            || checkpoint_id.contains('/')
            || checkpoint_id.contains('\\')
            || checkpoint_id.contains("..")
        {
            return Response::error(
                ControlError::rejected("invalid_request", "invalid checkpoint id"),
                "invalid checkpoint id",
            );
        }

        let dir = self.checkpoints_dir.join(&checkpoint_id);
        if let Err(err) = fs::create_dir_all(&dir) {
            let msg = format!("create checkpoint dir {}: {err}", dir.display());
            return Response::error(ControlError::rejected("checkpoint_failed", &msg), msg);
        }

        let memory_path = dir.join(UNKERNEL_CHECKPOINT_MEMORY);
        let stop = matches!(request.intent, CheckpointCaptureIntent::Park);
        let bytes = match UnkernelBackend::request_worker_snapshot(worker_sock, &memory_path, stop)
        {
            Ok(bytes) => bytes,
            Err(err) => {
                let msg = err.to_string();
                return Response::error(ControlError::rejected("checkpoint_failed", &msg), msg);
            }
        };

        let manifest = UnkernelCheckpointManifest {
            backend: AGENT_BACKEND_UNKERNEL.to_owned(),
            version: 1,
            checkpoint_id: checkpoint_id.clone(),
            memory_file: UNKERNEL_CHECKPOINT_MEMORY.to_owned(),
            memory_bytes: bytes,
            cpus: self.vcpus,
            memory_mib: self.memory_mib,
        };
        let manifest_path = dir.join(UNKERNEL_CHECKPOINT_MANIFEST);
        let manifest_tmp = dir.join(format!("{UNKERNEL_CHECKPOINT_MANIFEST}.tmp"));
        let write_result = serde_json::to_vec_pretty(&manifest)
            .map_err(|err| err.to_string())
            .and_then(|json| fs::write(&manifest_tmp, json).map_err(|err| err.to_string()))
            .and_then(|()| {
                fs::rename(&manifest_tmp, &manifest_path).map_err(|err| err.to_string())
            });
        if let Err(err) = write_result {
            let msg = format!("write unkernel checkpoint manifest: {err}");
            return Response::error(ControlError::rejected("checkpoint_failed", &msg), msg);
        }

        let state = CheckpointState {
            configuration: None,
            checkpoint_id: checkpoint_id.clone(),
            checkpoint_root: checkpoint_id,
            path: dir,
            memory_mode: "unkernel-snapshot".into(),
            memory_logical_bytes: u64::from(self.memory_mib) << 20,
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
                            "secret updates require the net feature",
                        ),
                        "live secret reconfiguration is unavailable",
                    )
                }
            }
            ControlOperation::CheckpointCreate(request) => self.handle_checkpoint_create(request),
            ControlOperation::PauseState => {
                let state = PauseState {
                    paused: false,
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
            ControlOperation::GenerationOne(ControlRequest::MemoryTarget { .. })
            | ControlOperation::GenerationOne(ControlRequest::CpuTarget { .. }) => Response::error(
                ControlError::rejected(
                    "unsupported_operation",
                    "live CPU and memory hotplug are not supported on the unkernel backend",
                ),
                "live CPU and memory hotplug are not supported on the unkernel backend",
            ),
            _ => Response::error(
                ControlError::rejected(
                    "unsupported_operation",
                    "this control operation is not supported on the unkernel backend",
                ),
                "this control operation is not supported on the unkernel backend",
            ),
        }
    }
}
