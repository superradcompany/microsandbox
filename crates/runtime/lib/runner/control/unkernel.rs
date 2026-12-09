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

use std::collections::BTreeMap;
use std::fs;
use std::num::{NonZeroU8, NonZeroU32};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use microsandbox_db::DbWriteConnection;
use microsandbox_protocol::AGENT_BACKEND_UNKERNEL;
use microsandbox_protocol::control::*;
use microsandbox_types::ExecLimits;

use super::handler::{Handler, Reply, Response};
use crate::backend::{
    UNKERNEL_CHECKPOINT_MANIFEST, UNKERNEL_CHECKPOINT_MEMORY, UnkernelBackend,
    UnkernelCheckpointManifest,
};
use crate::retention::{
    ConfigurationCaptureContext, FrozenAllocation, FrozenCapacity, MountedStorageEvidence,
    RetentionJournal,
};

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

/// Host-only control handler for an `unkernel` sandbox process.
pub(crate) struct UnkernelControlHandler {
    vcpus: u8,
    memory_mib: u32,
    checkpoints_dir: PathBuf,
    worker_control_sock: Option<PathBuf>,
    worker_pid: Arc<AtomicU32>,
    paused: Mutex<bool>,
    capture_authority: Option<UnkernelCaptureAuthority>,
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
        worker_pid: Arc<AtomicU32>,
        capture_authority: Option<UnkernelCaptureAuthority>,
        #[cfg(feature = "net")] secrets: Option<
            microsandbox_network::secrets::handle::SecretsHandle,
        >,
    ) -> Self {
        Self {
            vcpus,
            memory_mib,
            checkpoints_dir,
            worker_control_sock,
            worker_pid,
            paused: Mutex::new(false),
            capture_authority,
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
        let capture_enabled = self.capture_authority.is_some();
        RuntimeCapabilities {
            resize_operations: false,
            configuration_capture: capture_enabled,
            configuration_block_capacity: capture_enabled,
            configuration_exec_limits: capture_enabled,
            configuration_freeze_resources: capture_enabled,
            configuration_storage: capture_enabled,
            root_disk_grow: false,
            guest_flush_policy: false,
            optional_disk_integrity: false,
            branch_create: false,
            branch_memfd: false,
            pause_resume: cfg!(unix),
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
        let capacity = FrozenCapacity {
            cpus: NonZeroU8::new(self.vcpus)
                .map(FrozenAllocation::Observed)
                .unwrap_or(FrozenAllocation::NotObserved),
            memory_mib: NonZeroU32::new(self.memory_mib)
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
        let mut paused_guard = self.paused.lock().unwrap_or_else(|e| e.into_inner());
        let was_paused = *paused_guard;
        if was_paused && let Err(err) = self.signal_worker_cont() {
            return Response::error(ControlError::rejected("checkpoint_failed", &err), err);
        }

        let snapshot_result =
            UnkernelBackend::request_worker_snapshot(worker_sock, &memory_path, stop);

        if was_paused && !stop {
            if let Err(err) = self.signal_worker_stop() {
                tracing::warn!(%err, "failed to re-pause unkernel worker after checkpoint");
                *paused_guard = false;
            }
        } else if stop {
            *paused_guard = false;
        }
        drop(paused_guard);

        let bytes = match snapshot_result {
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

        let configuration = match self.capture_configuration_receipt(&checkpoint_id, &checkpoint_id)
        {
            Ok(receipt) => receipt,
            Err(err) => {
                return Response::error(ControlError::rejected("checkpoint_failed", &err), err);
            }
        };

        let state = CheckpointState {
            configuration,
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

    #[cfg(not(unix))]
    fn signal_worker_stop(&self) -> Result<(), String> {
        Err("live VM pause is only supported on Unix hosts".into())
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

    #[cfg(not(unix))]
    fn signal_worker_cont(&self) -> Result<(), String> {
        Err("live VM resume is only supported on Unix hosts".into())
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
            ControlOperation::Pause(_) => self.handle_pause(),
            ControlOperation::Resume => self.handle_resume(),
            ControlOperation::PauseState => self.handle_pause_state(),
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
            256,
            dir.path().to_path_buf(),
            None,
            pid,
            None,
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
}
