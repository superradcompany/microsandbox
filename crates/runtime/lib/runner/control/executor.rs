//! Runtime-owned serialization and fencing for host control mutations.

use std::collections::{BTreeMap, VecDeque};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use microsandbox_protocol::bootstrap::GuestBootstrap;
use microsandbox_protocol::control::ControlError as FramedControlError;
use microsandbox_protocol::resize::{ResizeRequest, ResizeResponse, ResizeTarget};
use microsandbox_types::modify::{ResourceConvergenceState, ResourceKind, ResourceResizeStatus};
use rand::Rng as _;
use sha2::{Digest as _, Sha256};

use super::resize::ResizeTracker;
use super::resize_observer::ResizeObserver;
use crate::checkpoint::{CheckpointCoordinator, CheckpointResult, UserPause};
use crate::control::*;
use crate::launch::RuntimeSupervisionConfig;
use crate::metrics::ConfirmedMemoryLimit;
use crate::relay::RelayIdleState;
use crate::runner::agent_connection::AgentConnector;
use crate::runner::jobs::JobManager;
use crate::vm::VmConfig;

#[path = "executor/labels.rs"]
mod labels;

use super::durable::{ReplayLookup, RuntimeDurableState};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const MAX_DEDUP_RESPONSES: usize = 256;
const MAX_CONTROL_ID_BYTES: usize = 128;
const RUNTIME_BOOT_ID_FILE: &str = "runtime-boot-id";

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// One in-process authority for all host-owned runtime mutations.
pub struct RuntimeControlExecutor {
    #[cfg(target_os = "linux")]
    branch_grants: Option<Arc<crate::client::branch_grant::BranchGrantStore>>,
    pub(super) signal_runtime: tokio::runtime::Handle,
    signal_workload: std::sync::Arc<crate::runner::workload_control::WorkloadControl>,
    jobs: Arc<JobManager>,
    pause_observation: std::sync::RwLock<ControlResponse>,
    resident_paused: std::sync::Arc<std::sync::atomic::AtomicBool>,
    pub(super) vm: msb_krun::VmControl,
    pub(super) agent: AgentConnector,
    #[cfg(feature = "net")]
    secrets: Option<microsandbox_network::secrets::handle::SecretsHandle>,
    pub(super) state: Mutex<ExecutorState>,
    pub(super) resize_observer: ResizeObserver,
    retention_db: Option<microsandbox_db::DbWriteConnection>,
    runtime_script_root: Option<std::fs::File>,
    mounted_filesystems: crate::retention::MountedStorageEvidence,
    managed_block_mounts: BTreeMap<String, String>,
}

pub(super) struct ExecutorState {
    runtime_boot_id: String,
    pub(super) resize: ResizeTracker,
    revision: u64,
    pub(super) lifecycle: RuntimeLifecycle,
    dedup: BTreeMap<String, DedupEntry>,
    dedup_order: VecDeque<String>,
    framed_dedup: BTreeMap<String, FramedDedupEntry>,
    framed_dedup_order: VecDeque<String>,
    checkpoint: CheckpointCoordinator,
    pub(super) user_pause: Option<UserPause>,
    retention: Option<crate::retention::RetentionJournal>,
    activation_confirmed: bool,
    durable: Option<RuntimeDurableState>,
    durability_degraded: Option<String>,
}

#[derive(Clone)]
struct DedupEntry {
    fingerprint: [u8; 32],
    response: ControlEnvelopeResponse,
}

#[derive(Clone)]
struct FramedDedupEntry {
    fingerprint: [u8; 32],
    result: microsandbox_protocol::control::FencedResult,
}

/// Transport-independent admission metadata. Released requests retain their original fingerprint;
/// the scoped variant never acquires a JSON opcode or substitutes dummy paths into legacy input.
struct AdmittedEnvelope {
    protocol_version: u16,
    request_id: String,
    runtime_boot_id: String,
    expected_revision: Option<u64>,
    operation_id: Option<String>,
    command: AdmittedCommand,
}

enum AdmittedCommand {
    Legacy(ControlRequest),
    #[cfg(target_os = "linux")]
    Scoped(microsandbox_protocol::control::BranchCaptureScoped),
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl RuntimeControlExecutor {
    pub(crate) fn jobs(&self) -> Arc<JobManager> {
        Arc::clone(&self.jobs)
    }

    /// Construct an executor and atomically publish a fresh runtime boot identity.
    // Construction binds the VM, guest channel, and host lifecycle resources once.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        vm: msb_krun::VmControl,
        #[cfg(feature = "net")] secrets: Option<
            microsandbox_network::secrets::handle::SecretsHandle,
        >,
        runtime_dir: &Path,
        runtime_supervision: Option<RuntimeSupervisionConfig>,
        runtime_state: Option<RuntimeDurableState>,
        vm_config: &VmConfig,
        defer_memory_cache: bool,
        guest_bootstrap: &GuestBootstrap,
        runtime: tokio::runtime::Handle,
        agent: AgentConnector,
        relay_idle: Arc<RelayIdleState>,
        workload_control: std::sync::Arc<crate::runner::workload_control::WorkloadControl>,
        resident_paused: std::sync::Arc<std::sync::atomic::AtomicBool>,
        inherited_memory: Option<crate::checkpoint::LocalMemoryPin>,
        device_bindings: crate::checkpoint::CheckpointDeviceBindings,
        memory_limit: ConfirmedMemoryLimit,
        runtime_script_root: Option<std::fs::File>,
        mounted_filesystems: crate::runner::storage_observation::MountedFilesystemInventory,
        retention: Option<(
            crate::retention::RetentionJournal,
            microsandbox_db::DbWriteConnection,
        )>,
        runtime_boot_id: String,
        #[cfg(target_os = "linux")] branch_grants: Option<
            Arc<crate::client::branch_grant::BranchGrantStore>,
        >,
    ) -> Result<Self, String> {
        let (retention, retention_db) = retention.unzip();
        let durable = match (runtime_supervision, runtime_state) {
            (Some(identity), Some(state)) if state.matches_boot(identity, &runtime_boot_id) => {
                Some(state)
            }
            (None, None) => None,
            _ => {
                return Err("supervised runtime identity and admitted state must match".into());
            }
        };
        let jobs = crate::runner::jobs::JobManager::open(
            runtime_boot_id.clone(),
            runtime_dir
                .parent()
                .ok_or("runtime directory has no sandbox parent")?,
            agent.clone(),
            runtime.clone(),
            relay_idle,
        )?;
        persist_runtime_boot_id(runtime_dir, &runtime_boot_id)
            .map_err(|error| error.to_string())?;
        let mut checkpoint = CheckpointCoordinator::open(
            runtime_dir,
            vm_config,
            defer_memory_cache,
            guest_bootstrap,
            runtime.clone(),
            agent.clone(),
            workload_control.clone(),
            device_bindings,
        )?;
        checkpoint.inherit_local_memory(inherited_memory);
        Ok(Self {
            mounted_filesystems: mounted_filesystems.guest_evidence(guest_bootstrap),
            managed_block_mounts: crate::runner::storage_observation::managed_block_mounts(
                &vm_config.disks,
                guest_bootstrap,
            ),
            runtime_script_root,
            retention_db,
            #[cfg(target_os = "linux")]
            branch_grants,
            signal_runtime: runtime.clone(),
            signal_workload: std::sync::Arc::clone(&workload_control),
            jobs,
            pause_observation: std::sync::RwLock::new(ControlResponse {
                ok: true,
                pause: Some(crate::control::PauseControlState {
                    paused: false,
                    recovery_required: false,
                    capture_unavailable: None,
                }),
                ..Default::default()
            }),
            resident_paused,
            vm,
            agent,
            #[cfg(feature = "net")]
            secrets,
            resize_observer: ResizeObserver::new(
                vm_config.memory_mib,
                vm_config.max_memory_mib,
                memory_limit,
            ),
            state: Mutex::new(ExecutorState {
                resize: ResizeTracker::new(runtime_boot_id.clone()),
                runtime_boot_id,
                revision: 0,
                lifecycle: RuntimeLifecycle::Running,
                dedup: BTreeMap::new(),
                dedup_order: VecDeque::new(),
                framed_dedup: BTreeMap::new(),
                framed_dedup_order: VecDeque::new(),
                checkpoint,
                user_pause: None,
                retention,
                activation_confirmed: false,
                durable,
                durability_degraded: None,
            }),
        })
    }

    /// Confirm activation under the same authority used by both legacy and framed mutations.
    pub(crate) fn confirm_activation(
        &self,
        source: Option<crate::retention::RetentionSource>,
    ) -> Result<(), String> {
        let mut state = self.state.lock().unwrap();
        if let Some(journal) = &mut state.retention {
            journal
                .confirm_start(
                    source.map(|s| s.configuration),
                    self.signal_workload.boot_init(),
                )
                .map_err(|e| {
                    format!("active configuration confirmation failed after activation: {e}")
                })?;
        } else if source.is_some() {
            return Err("prepared runtimes must not receive private configuration".into());
        }
        state.activation_confirmed = true;
        Ok(())
    }

    /// Generate the shared startup/control identity before any guest activation.
    pub(crate) fn new_boot_identity() -> String {
        new_runtime_boot_id()
    }

    /// Execute a legacy command through the same exclusive mutation path.
    pub fn execute_legacy(&self, command: ControlRequest) -> ControlResponse {
        // Observation remains available during a long capture. It describes the last completed
        // lifecycle transition; it neither borrows nor releases mutation/pause authority.
        if matches!(command, ControlRequest::PauseState) {
            return self.pause_observation.read().unwrap().clone();
        }
        let mut state = self.state.lock().unwrap();
        let response = self.execute_locked(&mut state, command, None);
        *self.pause_observation.write().unwrap() = pause_response(&state);
        response
    }

    /// Execute a fenced, idempotent control request.
    pub fn execute(&self, envelope: ControlEnvelope) -> ControlEnvelopeResponse {
        let fingerprint = match fingerprint(&envelope) {
            Ok(fingerprint) => fingerprint,
            Err(message) => {
                return envelope_error(
                    &self.state.lock().unwrap(),
                    envelope.request_id,
                    "request_encoding_failed",
                    message,
                );
            }
        };
        self.execute_admitted(
            AdmittedEnvelope {
                protocol_version: envelope.protocol_version,
                request_id: envelope.request_id,
                runtime_boot_id: envelope.runtime_boot_id,
                expected_revision: envelope.expected_revision,
                operation_id: envelope.operation_id,
                command: AdmittedCommand::Legacy(envelope.command),
            },
            fingerprint,
        )
    }

    /// Same durable admission/replay machinery, with an explicit framed-only typed operation.
    pub fn execute_scoped(
        &self,
        request: microsandbox_protocol::control::BranchCaptureScoped,
    ) -> ControlEnvelopeResponse {
        #[cfg(target_os = "linux")]
        {
            let fingerprint = match crate::client::branch_grant::request_digest(&request) {
                Ok(value) => value,
                Err(error) => {
                    return envelope_error(
                        &self.state.lock().unwrap(),
                        request.request_id,
                        "invalid_request",
                        error.to_string(),
                    );
                }
            };
            self.execute_admitted(
                AdmittedEnvelope {
                    protocol_version: CONTROL_PROTOCOL_VERSION,
                    request_id: request.request_id.clone(),
                    runtime_boot_id: request.runtime_boot_id.clone(),
                    expected_revision: Some(request.expected_revision),
                    operation_id: Some(request.operation_id.clone()),
                    command: AdmittedCommand::Scoped(request),
                },
                fingerprint,
            )
        }
        #[cfg(not(target_os = "linux"))]
        envelope_error(
            &self.state.lock().unwrap(),
            request.request_id,
            "unsupported_operation",
            "scoped branch capture requires a prepared Linux runtime",
        )
    }

    /// Advertisement is tied to an actual shared capability store, never only a protocol version.
    pub fn supports_scoped_branch(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.branch_grants.is_some()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    fn execute_admitted(
        &self,
        envelope: AdmittedEnvelope,
        fingerprint: [u8; 32],
    ) -> ControlEnvelopeResponse {
        let mut state = self.state.lock().unwrap();
        if let Some(cached) = state.dedup.get(&envelope.request_id) {
            if cached.fingerprint == fingerprint {
                return cached.response.clone();
            }
            return envelope_error(
                &state,
                envelope.request_id,
                "request_id_conflict",
                "request id was already used for different command bytes",
            );
        }
        if let Some(durable) = state.durable.as_mut() {
            match durable.replay(&envelope.request_id, fingerprint) {
                Ok(ReplayLookup::Result(response)) => return *response,
                Ok(ReplayLookup::Conflict) => {
                    return envelope_error(
                        &state,
                        envelope.request_id,
                        "request_id_conflict",
                        "request id was already used for different command bytes",
                    );
                }
                Ok(ReplayLookup::Missing) => {}
                Err(error) => {
                    state.durability_degraded = Some(error.clone());
                    return envelope_error(
                        &state,
                        envelope.request_id,
                        "runtime_durability_degraded",
                        error,
                    );
                }
            }
        }
        if envelope.protocol_version != CONTROL_PROTOCOL_VERSION {
            return envelope_error(
                &state,
                envelope.request_id,
                "unsupported_protocol",
                format!(
                    "unsupported control protocol {} (expected {CONTROL_PROTOCOL_VERSION})",
                    envelope.protocol_version
                ),
            );
        }
        if !valid_control_id(&envelope.request_id)
            || envelope
                .operation_id
                .as_deref()
                .is_some_and(|id| !valid_control_id(id))
        {
            return envelope_error(
                &state,
                envelope.request_id,
                "invalid_identifier",
                "control identifiers must be non-empty printable ASCII and at most 128 bytes",
            );
        }
        if envelope.runtime_boot_id != state.runtime_boot_id {
            return envelope_error(
                &state,
                envelope.request_id,
                "stale_runtime_boot",
                "request targets a different runtime boot",
            );
        }
        if envelope
            .expected_revision
            .is_some_and(|expected| expected != state.revision)
        {
            return envelope_error(
                &state,
                envelope.request_id,
                "revision_conflict",
                "runtime revision changed before the request was applied",
            );
        }

        if let Some(error) = &state.durability_degraded {
            return envelope_error(
                &state,
                envelope.request_id,
                "runtime_durability_degraded",
                error.clone(),
            );
        }

        let revision = state.revision;
        if let Some(durable) = state.durable.as_mut()
            && let Err(error) = durable.record_accepted(
                &envelope.request_id,
                envelope.operation_id.as_deref(),
                fingerprint,
                revision,
            )
        {
            state.durability_degraded = Some(error.clone());
            return envelope_error(
                &state,
                envelope.request_id,
                "runtime_durability_degraded",
                error,
            );
        }

        let request_id = envelope.request_id;
        let response = match envelope.command {
            AdmittedCommand::Legacy(command) => self.execute_locked(&mut state, command, None),
            #[cfg(target_os = "linux")]
            AdmittedCommand::Scoped(request) => {
                self.execute_scoped_locked(&mut state, request, fingerprint)
            }
        };
        *self.pause_observation.write().unwrap() = pause_response(&state);
        let mut response = ControlEnvelopeResponse {
            request_id: request_id.clone(),
            runtime: snapshot_state(&state),
            response,
        };
        if let Some(durable) = state.durable.as_mut()
            && let Err(error) = durable.record_result(fingerprint, &response)
        {
            // The external mutation may already have happened. Cache and return an explicit
            // uncertain durability failure so an exact in-process retry cannot apply it twice.
            state.durability_degraded = Some(error.clone());
            response = envelope_error(
                &state,
                request_id.clone(),
                "runtime_durability_degraded",
                error,
            );
        }
        remember_response(&mut state, request_id, fingerprint, response.clone());
        response
    }

    /// Execute a fenced framed-only request (such as labels or tracked resize) under the same
    /// boot identity, revision fence, deduplication, and durable journal guarantees as `execute`.
    pub(super) fn execute_fenced_framed<F>(
        &self,
        request: &microsandbox_protocol::control::FencedRequest,
        execute: F,
    ) -> Result<microsandbox_protocol::control::FencedResult, FramedControlError>
    where
        F: FnOnce(&mut ExecutorState) -> Result<(bool, Vec<u8>), FramedControlError>,
    {
        let mut state = self.state.lock().unwrap();
        let mut hasher = Sha256::new();
        hasher.update(b"framed-fenced-v1\0");
        hasher.update(&request.command);
        let fingerprint: [u8; 32] = hasher.finalize().into();

        if let Some(cached) = state.framed_dedup.get(&request.request_id) {
            if cached.fingerprint == fingerprint {
                return Ok(cached.result.clone());
            }
            return Err(FramedControlError::rejected(
                "request_id_conflict",
                "request id was already used for different command bytes",
            ));
        }
        if state.dedup.contains_key(&request.request_id) {
            return Err(FramedControlError::rejected(
                "request_id_conflict",
                "request id was already used for different command bytes",
            ));
        }
        if let Some(durable) = state.durable.as_mut() {
            match durable.replay(&request.request_id, fingerprint) {
                Ok(ReplayLookup::Result(_)) => {
                    return Err(FramedControlError {
                        code: "replay_unavailable".into(),
                        message: "request was already executed and its framed response was evicted"
                            .into(),
                        effect: microsandbox_protocol::control::ErrorEffect::Unknown,
                    });
                }
                Ok(ReplayLookup::Conflict) => {
                    return Err(FramedControlError::rejected(
                        "request_id_conflict",
                        "request id was already used for different command bytes",
                    ));
                }
                Ok(ReplayLookup::Missing) => {}
                Err(error) => {
                    state.durability_degraded = Some(error.clone());
                    return Err(FramedControlError::rejected(
                        "runtime_durability_degraded",
                        error,
                    ));
                }
            }
        }
        if !valid_control_id(&request.request_id)
            || request
                .operation_id
                .as_deref()
                .is_some_and(|id| !valid_control_id(id))
        {
            return Err(FramedControlError::rejected(
                "invalid_identifier",
                "control identifiers must be non-empty printable ASCII and at most 128 bytes",
            ));
        }
        if request.runtime_boot_id != state.runtime_boot_id {
            return Err(FramedControlError::rejected(
                "stale_runtime_boot",
                "request targets a different runtime boot",
            ));
        }
        if request
            .expected_revision
            .is_some_and(|expected| expected != state.revision)
        {
            return Err(FramedControlError::rejected(
                "revision_conflict",
                "runtime revision changed before the request was applied",
            ));
        }
        if let Some(error) = &state.durability_degraded {
            return Err(FramedControlError::rejected(
                "runtime_durability_degraded",
                error.clone(),
            ));
        }

        let revision = state.revision;
        if let Some(durable) = state.durable.as_mut()
            && let Err(error) = durable.record_accepted(
                &request.request_id,
                request.operation_id.as_deref(),
                fingerprint,
                revision,
            )
        {
            state.durability_degraded = Some(error.clone());
            return Err(FramedControlError::rejected(
                "runtime_durability_degraded",
                error,
            ));
        }

        let (inner_ok, response_bytes) = execute(&mut state)?;
        *self.pause_observation.write().unwrap() = pause_response(&state);
        let runtime = snapshot_state(&state);
        let journal_envelope = ControlEnvelopeResponse {
            request_id: request.request_id.clone(),
            runtime: runtime.clone(),
            response: ControlResponse {
                ok: inner_ok,
                ..Default::default()
            },
        };
        if let Some(durable) = state.durable.as_mut()
            && let Err(error) = durable.record_result(fingerprint, &journal_envelope)
        {
            state.durability_degraded = Some(error.clone());
            return Err(FramedControlError {
                code: "runtime_durability_degraded".into(),
                message: error,
                effect: microsandbox_protocol::control::ErrorEffect::Unknown,
            });
        }

        let fenced = microsandbox_protocol::control::FencedResult {
            request_id: request.request_id.clone(),
            runtime: microsandbox_protocol::control::RuntimeState {
                runtime_boot_id: runtime.runtime_boot_id,
                revision: runtime.revision,
                lifecycle: match runtime.lifecycle {
                    RuntimeLifecycle::Running => {
                        microsandbox_protocol::control::RuntimeLifecycleState::Running
                    }
                    RuntimeLifecycle::Quiescing => {
                        microsandbox_protocol::control::RuntimeLifecycleState::Quiescing
                    }
                    RuntimeLifecycle::Quiesced => {
                        microsandbox_protocol::control::RuntimeLifecycleState::Quiesced
                    }
                    RuntimeLifecycle::Retiring => {
                        microsandbox_protocol::control::RuntimeLifecycleState::Retiring
                    }
                },
            },
            response: response_bytes,
        };
        while state.framed_dedup.len() >= MAX_DEDUP_RESPONSES {
            if let Some(oldest) = state.framed_dedup_order.pop_front() {
                state.framed_dedup.remove(&oldest);
            }
        }
        state
            .framed_dedup_order
            .push_back(request.request_id.clone());
        state.framed_dedup.insert(
            request.request_id.clone(),
            FramedDedupEntry {
                fingerprint,
                result: fenced.clone(),
            },
        );
        Ok(fenced)
    }

    /// Read or apply an operation under the same authority as legacy setters.
    pub(crate) fn resize_request(
        &self,
        request: ResizeRequest,
    ) -> Result<ResizeResponse, FramedControlError> {
        let mut state = self.state.lock().unwrap();
        self.resize_request_locked(&mut state, request)
    }

    pub(super) fn resize_request_locked(
        &self,
        state: &mut ExecutorState,
        request: ResizeRequest,
    ) -> Result<ResizeResponse, FramedControlError> {
        let (boot, id) = match &request {
            ResizeRequest::Hello => (None, None),
            ResizeRequest::Read {
                runtime_boot_id,
                id,
            } => (Some(runtime_boot_id), Some(id)),
            ResizeRequest::Apply {
                runtime_boot_id, ..
            }
            | ResizeRequest::ApplyPair {
                runtime_boot_id, ..
            } => (Some(runtime_boot_id), None),
            ResizeRequest::Current { runtime_boot_id } => (Some(runtime_boot_id), None),
        };
        if boot.is_some_and(|boot| boot != &state.runtime_boot_id) {
            return Err(FramedControlError::rejected(
                "runtime_changed",
                "resize history belongs to a different runtime incarnation",
            ));
        }
        if id.is_some_and(|id| !valid_control_id(id)) {
            return Err(FramedControlError::rejected(
                "invalid_identifier",
                "resize identity must be nonempty printable ASCII of at most 128 bytes",
            ));
        }
        // The dispatcher serializes ordinary requests across connections. Releasing
        // `state` before a synchronous guest query would still block that queue. Reads
        // return retained evidence and coalesce a wake for the existing observer instead.
        if matches!(
            &request,
            ResizeRequest::Read { .. } | ResizeRequest::Current { .. }
        ) {
            if state.lifecycle != RuntimeLifecycle::Running || state.user_pause.is_some() {
                state.resize.mark_pending_paused();
            }
            self.resize_observer.wake.notify_one();
        }
        let operations = match request {
            ResizeRequest::Hello => Vec::new(),
            ResizeRequest::Apply { target, .. } => {
                vec![self.apply_tracked_target(state, target)?]
            }
            ResizeRequest::ApplyPair {
                online, total_mib, ..
            } => {
                let cpu = ResizeTarget::Cpus { online };
                let memory = ResizeTarget::Memory { total_mib };
                if self.vm.cpu_state().is_none() || self.vm.memory_state().is_none() {
                    return Err(FramedControlError::rejected(
                        "resize_unavailable",
                        "both devices must support live resize",
                    ));
                }
                if !state.resize.admits(&cpu)
                    || !state.resize.admits(&memory)
                    || state.revision.checked_add(2).is_none()
                {
                    return Err(FramedControlError::rejected(
                        "resize_generation_exhausted",
                        "unable to record both resize operations",
                    ));
                }
                // The memory setter checks fresh pressure before touching either device.
                // Keep the lock through both admissions so no control request interleaves.
                let memory = self.apply_tracked_target(state, memory)?;
                let cpu = self.apply_tracked_target(state, cpu).map_err(|mut error| {
                    error.effect = microsandbox_protocol::control::ErrorEffect::Unknown;
                    error.message = format!(
                        "memory target was accepted before CPU update failed: {}",
                        error.message
                    );
                    error
                })?;
                vec![cpu, memory]
            }
            ResizeRequest::Read { id, .. } => {
                if state.resize.get(&id).is_none() {
                    return Err(FramedControlError::rejected(
                        "resize_history_unavailable",
                        "resize identity is unknown or no longer retained in this runtime",
                    ));
                }
                vec![state.resize.get(&id).unwrap().clone()]
            }
            ResizeRequest::Current { .. } => state.resize.current(),
        };
        Ok(ResizeResponse {
            tracking: state.resize.tracking(),
            operations,
        })
    }

    fn apply_tracked_target(
        &self,
        state: &mut ExecutorState,
        target: ResizeTarget,
    ) -> Result<microsandbox_protocol::resize::ResizeOperation, FramedControlError> {
        let id = format!("resize-{}", new_runtime_boot_id());
        let command = match target {
            ResizeTarget::Cpus { online } => ControlRequest::CpuTarget { online },
            ResizeTarget::Memory { total_mib } => ControlRequest::MemoryTarget { total_mib },
        };
        let result = self.execute_locked(state, command, Some(id.clone()));
        if !result.ok {
            if result.error_code.as_deref() == Some("memory_pressure") {
                return Err(FramedControlError::rejected(
                    "memory_pressure",
                    result
                        .error
                        .unwrap_or_else(|| "insufficient available guest memory".into()),
                ));
            }
            return Err(FramedControlError {
                code: result.error_code.unwrap_or_else(|| "resize_failed".into()),
                message: result
                    .error
                    .unwrap_or_else(|| "resize was not accepted".into()),
                effect: microsandbox_protocol::control::ErrorEffect::Unknown,
            });
        }
        Ok(state
            .resize
            .get(&id)
            .expect("successful resize is recorded before reply")
            .clone())
    }

    #[cfg(target_os = "linux")]
    fn execute_scoped_locked(
        &self,
        state: &mut ExecutorState,
        request: microsandbox_protocol::control::BranchCaptureScoped,
        digest: [u8; 32],
    ) -> ControlResponse {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (state, request, digest);
            control_error(
                "unsupported_operation",
                "scoped branch capture requires Linux",
            )
        }
        #[cfg(target_os = "linux")]
        {
            let Some(grants) = &self.branch_grants else {
                return control_error(
                    "unsupported_operation",
                    "scoped branch capture requires a prepared runtime",
                );
            };
            let grant = match grants.consume(&request) {
                Ok(grant) => grant,
                Err(error) => return control_error("invalid_branch_grant", error.to_string()),
            };
            // Once accepted, every terminal result consumes the grant, including a pre-effect
            // refusal. Otherwise a failed request could retain the sole pending allowance.
            if self.jobs.active() {
                return control_error(
                    "active_jobs",
                    "full capture and fork are unavailable while managed jobs are active",
                );
            }
            if state.lifecycle != RuntimeLifecycle::Running && state.user_pause.is_none() {
                return control_error(
                    "runtime_busy",
                    "runtime lifecycle does not currently admit mutations",
                );
            }
            if state.revision == u64::MAX {
                return control_error("revision_exhausted", "runtime revision space is exhausted");
            }
            state.lifecycle = RuntimeLifecycle::Quiescing;
            let result =
                state
                    .checkpoint
                    .branch_scoped(&self.vm, &grant, state.user_pause.as_ref());
            let response = match result {
                Ok(_) => {
                    state.lifecycle = if state.user_pause.is_some() {
                        RuntimeLifecycle::Quiesced
                    } else {
                        RuntimeLifecycle::Running
                    };
                    match state.revision.checked_add(1) {
                        Some(revision) => state.revision = revision,
                        None => {
                            return control_error(
                                "revision_exhausted",
                                "runtime revision space is exhausted",
                            );
                        }
                    }
                    ControlResponse {
                        ok: true,
                        scoped_branch: Some(
                            microsandbox_protocol::control::BranchCaptureScopedResult {
                                request_id: request.request_id,
                                operation_id: request.operation_id,
                                grant_id: request.grant_id,
                                branch_id: request.branch_id,
                                grant_digest: digest.to_vec(),
                                runtime: microsandbox_protocol::control::RuntimeState {
                                    runtime_boot_id: state.runtime_boot_id.clone(),
                                    revision: state.revision,
                                    lifecycle: if state.user_pause.is_some() {
                                        microsandbox_protocol::control::RuntimeLifecycleState::Quiesced
                                    } else {
                                        microsandbox_protocol::control::RuntimeLifecycleState::Running
                                    },
                                },
                            },
                        ),
                        ..Default::default()
                    }
                }
                Err(error) => {
                    if error.keep_paused {
                        state.user_pause = None;
                    }
                    state.lifecycle = if error.keep_paused || state.user_pause.is_some() {
                        RuntimeLifecycle::Quiesced
                    } else {
                        RuntimeLifecycle::Running
                    };
                    control_error("branch_failed", error.to_string())
                }
            };
            self.resident_paused.store(
                state.lifecycle == RuntimeLifecycle::Quiesced,
                std::sync::atomic::Ordering::Release,
            );
            response
        }
    }

    /// Return the current immutable boot identity and mutation revision.
    pub fn state(&self) -> RuntimeControlState {
        snapshot_state(&self.state.lock().unwrap())
    }

    /// Admit a bounded job operation under the same lifecycle lock as full capture and pause.
    pub(crate) fn job_request(
        &self,
        request: microsandbox_protocol::jobs::JobRequest,
    ) -> microsandbox_protocol::jobs::JobResponse {
        let state = self.state.lock().unwrap();
        if matches!(
            request.operation,
            microsandbox_protocol::jobs::JobOperation::Hello
                | microsandbox_protocol::jobs::JobOperation::Start { .. }
                | microsandbox_protocol::jobs::JobOperation::StartWithBindings { .. }
        ) && !self
            .signal_workload
            .ordinary_writer()
            .ok()
            .flatten()
            .is_some_and(|writer| {
                writer
                    .exec_controls
                    .enabled
                    .load(std::sync::atomic::Ordering::Acquire)
            })
        {
            return microsandbox_protocol::jobs::JobResponse::error(
                "unsupported_feature",
                "managed jobs require a guest with bounded stdin and execution control support",
            );
        }
        if self
            .signal_workload
            .ordinary_writer()
            .ok()
            .flatten()
            .is_some_and(|writer| {
                writer
                    .exec_controls
                    .stopping
                    .load(std::sync::atomic::Ordering::Acquire)
            })
            && matches!(
                request.operation,
                microsandbox_protocol::jobs::JobOperation::Start { .. }
                    | microsandbox_protocol::jobs::JobOperation::StartWithBindings { .. }
                    | microsandbox_protocol::jobs::JobOperation::Write { .. }
                    | microsandbox_protocol::jobs::JobOperation::Eof { .. }
            )
        {
            return microsandbox_protocol::jobs::JobResponse::error(
                "runtime_stopping",
                "sandbox is stopping; new job input is closed",
            );
        }
        self.jobs.request(
            request,
            state.lifecycle == RuntimeLifecycle::Running && state.user_pause.is_none(),
        )
    }

    pub(crate) fn exec_signal(
        &self,
        request: microsandbox_protocol::exec_control::ExecControlRequest,
    ) -> microsandbox_protocol::exec_control::ExecControlResponse {
        let writer = match self.signal_workload.ordinary_writer() {
            Ok(Some(writer)) => writer,
            _ => {
                return microsandbox_protocol::exec_control::ExecControlResponse::error(
                    "runtime_closed",
                    "execution transport is unavailable",
                );
            }
        };
        // The dispatch worker is blocking, while guest I/O runs on the independent runtime.
        // No lifecycle lock crosses this wait: snapshot gates still apply inside relay admission.
        self.signal_runtime
            .block_on(writer.exec_controls.signal(&writer, request))
    }

    /// Synchronize an orderly terminal disposition before the VMM calls `_exit()`.
    pub(crate) fn record_terminal(&self, disposition: &str, exit_code: i32) -> Result<(), String> {
        let mut state = self.state.lock().unwrap();
        state.lifecycle = RuntimeLifecycle::Retiring;
        let revision = state.revision;
        match state.durable.as_mut() {
            Some(durable) => durable.record_terminal(revision, disposition, exit_code),
            None => Ok(()),
        }
    }

    fn execute_locked(
        &self,
        state: &mut ExecutorState,
        request: ControlRequest,
        resize_id: Option<String>,
    ) -> ControlResponse {
        let resize_target = match &request {
            ControlRequest::CpuTarget { online } => Some(ResizeTarget::Cpus { online: *online }),
            ControlRequest::MemoryTarget { total_mib } => Some(ResizeTarget::Memory {
                total_mib: *total_mib,
            }),
            _ => None,
        };
        if resize_target
            .as_ref()
            .is_some_and(|target| !state.resize.admits(target))
        {
            return control_error(
                "resize_generation_exhausted",
                "resize generation cannot advance",
            );
        }
        if self.signal_workload.exec_defaults_pending()
            && matches!(
                request,
                ControlRequest::CheckpointCreate { .. }
                    | ControlRequest::DiskCheckpointCreate { .. }
                    | ControlRequest::BranchCreate { .. }
                    | ControlRequest::BranchCreateMemfd { .. }
                    | ControlRequest::Pause
                    | ControlRequest::PauseWithGuestFlush { .. }
            )
        {
            return control_error(
                "runtime_busy",
                "sandbox exec defaults are still being applied",
            );
        }
        // Capturing an active job without its host ownership would restore an unattachable
        // process. Gate every full-capture entry point, including legacy and descriptor forms.
        if matches!(
            request,
            ControlRequest::CheckpointCreate { .. }
                | ControlRequest::BranchCreate { .. }
                | ControlRequest::BranchCreateMemfd { .. }
        ) && self.jobs.active()
        {
            return control_error(
                "active_jobs",
                "full capture and fork are unavailable while managed jobs are active; wait for or terminate those jobs first",
            );
        }
        let memory_backing = match &request {
            ControlRequest::BranchCreateMemfd {
                backing: Some(file),
                ..
            } if cfg!(target_os = "linux") => Some(file.clone()),
            ControlRequest::BranchCreateMemfd { .. } => {
                return control_error(
                    "missing_memory_handoff",
                    "branch requires a Linux memory descriptor",
                );
            }
            _ => None,
        };
        // Gate the authoritative operation, including idempotent Resume on a running VM.
        // Clients need no separate capability exchange, and refusal never changes ownership.
        if matches!(
            request,
            ControlRequest::Pause
                | ControlRequest::PauseWithGuestFlush { .. }
                | ControlRequest::Resume
        ) && let Some(response) =
            unsupported_lifecycle_request(&request, self.vm.clock_sync_supported())
        {
            return response;
        }
        let mutation = matches!(
            request,
            ControlRequest::MemoryTarget { .. }
                | ControlRequest::RootDiskGrow { .. }
                | ControlRequest::CpuTarget { .. }
                | ControlRequest::SecretsUpdate { .. }
                | ControlRequest::CheckpointCreate { .. }
                | ControlRequest::DiskCheckpointCreate { .. }
                | ControlRequest::BranchCreate { .. }
                | ControlRequest::BranchCreateMemfd { .. }
                | ControlRequest::DiskCompact { dry_run: false, .. }
                | ControlRequest::Pause
                | ControlRequest::PauseWithGuestFlush { .. }
                | ControlRequest::Resume
        );
        let resident_operation = state.user_pause.is_some()
            && matches!(
                request,
                ControlRequest::Pause
                    | ControlRequest::PauseWithGuestFlush { .. }
                    | ControlRequest::Resume
                    | ControlRequest::CheckpointCreate { .. }
                    | ControlRequest::DiskCheckpointCreate { .. }
                    | ControlRequest::BranchCreate { .. }
                    | ControlRequest::BranchCreateMemfd { .. }
            );
        if mutation && !state.activation_confirmed {
            return control_error(
                "runtime_busy",
                "runtime activation has not confirmed its configuration",
            );
        }
        if mutation && state.lifecycle != RuntimeLifecycle::Running && !resident_operation {
            return control_error(
                "runtime_busy",
                "runtime lifecycle does not currently admit mutations",
            );
        }

        if let ControlRequest::MemoryTarget { total_mib } = &request
            && let Some(reason) = self.unsafe_memory_shrink(*total_mib)
        {
            return control_error("memory_pressure", reason);
        }

        if mutation {
            // Even a failed capture can pause and resume the VM without advancing the public
            // revision. Invalidate in-flight guest evidence before attempting any mutation.
            state.resize.invalidate_observation();
            self.resize_observer.wake.notify_one();
        }
        let pause_policy = match &request {
            ControlRequest::PauseWithGuestFlush { guest_flush } => Some(*guest_flush),
            _ => None,
        };
        let configuration_change = matches!(
            request,
            ControlRequest::CpuTarget { .. }
                | ControlRequest::MemoryTarget { .. }
                | ControlRequest::RootDiskGrow { .. }
                | ControlRequest::SecretsUpdate { .. }
        );
        let mut next_source = if configuration_change && let Some(retention) = &mut state.retention
        {
            let source = retention
                .record()
                .confirmed
                .as_ref()
                .filter(|confirmed| confirmed.owner == retention.record().owner)
                .and_then(|confirmed| confirmed.source.clone());
            let next_source = source.and_then(|source| retained_source_after(source, &request));
            if let Err(error) = retention.begin_modify() {
                return control_error(
                    "configuration_not_applied",
                    format!(
                        "change refused before application: cannot record configuration transition: {error}"
                    ),
                );
            }
            next_source
        } else {
            None
        };
        let response =
            match request {
                ControlRequest::DiskCheckpointCreate {
                    retain_configuration,
                    retain_configuration_block_capacity,
                    retain_configuration_exec_limits,
                    retain_configuration_freeze_resources,
                    retain_configuration_storage,
                    checkpoint_id,
                    guest_flush,
                } => {
                    if retain_configuration_block_capacity == Some(true)
                        && retain_configuration_storage != Some(true)
                    {
                        return control_error(
                            "invalid_request",
                            "block capacity requires mounted storage evidence",
                        );
                    }
                    if (retain_configuration_storage == Some(true)
                        || retain_configuration_exec_limits == Some(true)
                        || retain_configuration_freeze_resources == Some(true))
                        && retain_configuration != Some(true)
                    {
                        return control_error(
                            "invalid_request",
                            "optional evidence requires configuration capture",
                        );
                    }
                    let direct = state.retention.as_ref().zip(self.retention_db.as_ref());
                    if retain_configuration == Some(true) && direct.is_none() {
                        return control_error(
                            "supervisor_required",
                            "prepared runtime cannot issue host configuration receipts",
                        );
                    }
                    state.lifecycle = RuntimeLifecycle::Quiescing;
                    let configuration = direct.filter(|_| retain_configuration == Some(true)).map(
                        |(journal, db)| {
                            crate::retention::ConfigurationCaptureContext::new(
                                journal,
                                db,
                                self.runtime_script_root.as_ref(),
                                (retain_configuration_storage == Some(true))
                                    .then_some(&self.mounted_filesystems),
                                (retain_configuration_block_capacity == Some(true))
                                    .then_some(&self.managed_block_mounts),
                                // Ready belongs to this executor's guest and the policy is immutable.
                                // Older guests omit it; never manufacture current defaults as evidence.
                                (retain_configuration_exec_limits == Some(true))
                                    .then(|| {
                                        self.signal_workload
                                            .ready()
                                            .ok()
                                            .and_then(|(_, ready)| ready.public.exec_limits)
                                    })
                                    .flatten(),
                                retain_configuration_freeze_resources == Some(true),
                            )
                        },
                    );
                    match state.checkpoint.capture_disk(
                        &self.vm,
                        &checkpoint_id,
                        state.user_pause.as_ref(),
                        guest_flush,
                        configuration.as_ref(),
                    ) {
                        Ok(result) => {
                            state.lifecycle = if state.user_pause.is_some() {
                                RuntimeLifecycle::Quiesced
                            } else {
                                RuntimeLifecycle::Running
                            };
                            ControlResponse {
                                ok: true,
                                disk_checkpoint: Some(result),
                                ..Default::default()
                            }
                        }
                        Err(error) => {
                            tracing::warn!(
                                checkpoint_id = %checkpoint_id,
                                keep_paused = error.keep_paused,
                                error = %error,
                                "disk checkpoint control request failed"
                            );
                            if error.keep_paused {
                                state.user_pause = None;
                            }
                            state.lifecycle = if error.keep_paused || state.user_pause.is_some() {
                                RuntimeLifecycle::Quiesced
                            } else {
                                RuntimeLifecycle::Running
                            };
                            control_error("disk_checkpoint_failed", error.to_string())
                        }
                    }
                }
                ControlRequest::Pause | ControlRequest::PauseWithGuestFlush { .. } => {
                    if let (Some(paused), Some(policy)) = (state.user_pause.as_ref(), pause_policy)
                        && let Err(error) = state
                            .checkpoint
                            .validate_paused_flush(&self.vm, paused, policy)
                    {
                        return control_error("guest_flush_required", error);
                    }
                    if state.user_pause.is_none() {
                        self.resident_paused
                            .store(true, std::sync::atomic::Ordering::Release);
                        let attempt = format!("pause-{}-{}", state.runtime_boot_id, state.revision);
                        state.lifecycle = RuntimeLifecycle::Quiescing;
                        match state
                            .checkpoint
                            .pause_user(&self.vm, &attempt, pause_policy)
                        {
                            Ok(paused) => {
                                state.user_pause = Some(paused);
                                state.lifecycle = RuntimeLifecycle::Quiesced;
                            }
                            Err(error) => {
                                state.lifecycle = if error.keep_paused {
                                    RuntimeLifecycle::Quiesced
                                } else {
                                    RuntimeLifecycle::Running
                                };
                                self.resident_paused
                                    .store(error.keep_paused, std::sync::atomic::Ordering::Release);
                                return control_error("pause_failed", error.to_string());
                            }
                        }
                    }
                    pause_response(state)
                }
                ControlRequest::Resume => {
                    if let Some(paused) = state.user_pause.take() {
                        if let Err(error) = state.checkpoint.resume_user(&self.vm, &paused) {
                            // A failed resume becomes recovery-owned, never a public resume token.
                            state.lifecycle = RuntimeLifecycle::Quiesced;
                            return control_error("resume_recovery_required", error.to_string());
                        }
                        state.lifecycle = RuntimeLifecycle::Running;
                        self.resident_paused
                            .store(false, std::sync::atomic::Ordering::Release);
                    }
                    pause_response(state)
                }
                ControlRequest::PauseState => pause_response(state),
                ControlRequest::RootDiskGrow { size_bytes } => {
                    match state.checkpoint.grow_root(&self.vm, size_bytes) {
                        Ok(root_disk) => ControlResponse {
                            ok: true,
                            root_disk: Some(root_disk),
                            ..Default::default()
                        },
                        Err(error) => {
                            if error.keep_paused {
                                state.lifecycle = RuntimeLifecycle::Quiesced;
                            }
                            control_error("root_disk_growth_incomplete", error.to_string())
                        }
                    }
                }
                ControlRequest::DiskCompact {
                    target,
                    layers,
                    dry_run,
                } => match state.checkpoint.compact(&self.vm, target, layers, dry_run) {
                    Ok(result) => ControlResponse {
                        ok: true,
                        compaction: Some(result),
                        ..Default::default()
                    },
                    Err(error) => {
                        if error.keep_paused {
                            state.lifecycle = RuntimeLifecycle::Quiesced;
                        }
                        control_error(
                            if error.keep_paused {
                                "compaction_recovery_required"
                            } else {
                                "compaction_failed"
                            },
                            error.to_string(),
                        )
                    }
                },
                ControlRequest::BranchCreate {
                    guest_flush,
                    record_integrity,
                    branch_id,
                    child_name,
                    memory_cache_dir,
                }
                | ControlRequest::BranchCreateMemfd {
                    guest_flush,
                    record_integrity,
                    branch_id,
                    child_name,
                    memory_cache_dir,
                    ..
                } => {
                    state.lifecycle = RuntimeLifecycle::Quiescing;
                    match state.checkpoint.branch(
                        &self.vm,
                        &branch_id,
                        &child_name,
                        &memory_cache_dir,
                        state.user_pause.as_ref(),
                        memory_backing.as_deref(),
                        record_integrity,
                        guest_flush,
                    ) {
                        Ok(result) => {
                            state.lifecycle = if state.user_pause.is_some() {
                                RuntimeLifecycle::Quiesced
                            } else {
                                RuntimeLifecycle::Running
                            };
                            ControlResponse {
                                ok: true,
                                branch: Some(result.path),
                                ..Default::default()
                            }
                        }
                        Err(error) => {
                            tracing::warn!(
                                branch_id = %branch_id,
                                child = %child_name,
                                keep_paused = error.keep_paused,
                                error = %error,
                                "branch control request failed"
                            );
                            if error.keep_paused {
                                state.user_pause = None;
                            }
                            state.lifecycle = if error.keep_paused || state.user_pause.is_some() {
                                RuntimeLifecycle::Quiesced
                            } else {
                                RuntimeLifecycle::Running
                            };
                            control_error("branch_failed", error.to_string())
                        }
                    }
                }
                ControlRequest::CheckpointCreate {
                    retain_configuration,
                    retain_configuration_block_capacity,
                    retain_configuration_exec_limits,
                    retain_configuration_freeze_resources,
                    retain_configuration_storage,
                    guest_flush,
                    checkpoint_id,
                    intent,
                    record_integrity,
                } => {
                    if retain_configuration_block_capacity == Some(true)
                        && retain_configuration_storage != Some(true)
                    {
                        return control_error(
                            "invalid_request",
                            "block capacity requires mounted storage evidence",
                        );
                    }
                    if (retain_configuration_storage == Some(true)
                        || retain_configuration_exec_limits == Some(true)
                        || retain_configuration_freeze_resources == Some(true))
                        && retain_configuration != Some(true)
                    {
                        return control_error(
                            "invalid_request",
                            "optional evidence requires configuration capture",
                        );
                    }
                    let direct = state.retention.as_ref().zip(self.retention_db.as_ref());
                    if retain_configuration == Some(true) && direct.is_none() {
                        return control_error(
                            "supervisor_required",
                            "prepared runtime cannot issue host configuration receipts",
                        );
                    }
                    state.lifecycle = RuntimeLifecycle::Quiescing;
                    let configuration = direct.filter(|_| retain_configuration == Some(true)).map(
                        |(journal, db)| {
                            crate::retention::ConfigurationCaptureContext::new(
                                journal,
                                db,
                                self.runtime_script_root.as_ref(),
                                (retain_configuration_storage == Some(true))
                                    .then_some(&self.mounted_filesystems),
                                (retain_configuration_block_capacity == Some(true))
                                    .then_some(&self.managed_block_mounts),
                                // Ready belongs to this executor's guest and the policy is immutable.
                                // Older guests omit it; never manufacture current defaults as evidence.
                                (retain_configuration_exec_limits == Some(true))
                                    .then(|| {
                                        self.signal_workload
                                            .ready()
                                            .ok()
                                            .and_then(|(_, ready)| ready.public.exec_limits)
                                    })
                                    .flatten(),
                                retain_configuration_freeze_resources == Some(true),
                            )
                        },
                    );
                    match state.checkpoint.capture(
                        &self.vm,
                        &checkpoint_id,
                        match intent {
                            CheckpointCaptureIntent::FullSnapshot => {
                                microsandbox_image::checkpoint::CaptureIntent::FullSnapshot
                            }
                            CheckpointCaptureIntent::Park => {
                                microsandbox_image::checkpoint::CaptureIntent::Park
                            }
                            CheckpointCaptureIntent::TransparentTransfer => {
                                microsandbox_image::checkpoint::CaptureIntent::TransparentTransfer
                            }
                        },
                        state.user_pause.as_ref(),
                        record_integrity,
                        guest_flush,
                        configuration.as_ref(),
                    ) {
                        Ok(result) => {
                            state.lifecycle = if state.user_pause.is_some() {
                                RuntimeLifecycle::Quiesced
                            } else {
                                RuntimeLifecycle::Running
                            };
                            checkpoint_response(Some(result), true, None, None)
                        }
                        Err(error) => {
                            tracing::warn!(
                                checkpoint_id = %checkpoint_id,
                                keep_paused = error.keep_paused,
                                error = %error,
                                "checkpoint control request failed"
                            );
                            // A failed rebind can invalidate the user's original pause authority.
                            // Recovery-owned suspension must never be released by ordinary resume.
                            if error.keep_paused {
                                state.user_pause = None;
                            }
                            state.lifecycle = if error.keep_paused || state.user_pause.is_some() {
                                RuntimeLifecycle::Quiesced
                            } else {
                                RuntimeLifecycle::Running
                            };
                            checkpoint_response(
                                error.published.as_deref().cloned(),
                                false,
                                Some("checkpoint_failed".into()),
                                Some(error.to_string()),
                            )
                        }
                    }
                }
                request => self.handle_request(request),
            };
        self.resident_paused.store(
            state.lifecycle != RuntimeLifecycle::Running,
            std::sync::atomic::Ordering::Release,
        );
        // A partially applied secret batch changes authoritative state too.
        let partial = matches!(
            response.secret_result,
            Some(microsandbox_protocol::control::SecretsResult::Failed {
                applied_count: 1..,
                ..
            })
        );
        if response.ok
            && let Some(target) = resize_target
        {
            let (accepted, status) = match &target {
                ResizeTarget::Cpus { online } => {
                    let observed = response
                        .cpu
                        .as_ref()
                        .expect("CPU setter returns its accepted state");
                    (
                        ResizeTarget::Cpus {
                            online: observed.requested_online,
                        },
                        ResourceResizeStatus {
                            resource: ResourceKind::Cpus,
                            requested: online.to_string(),
                            actual: observed.actual_online.to_string(),
                            enforced: observed.enforced.to_string(),
                            state: ResourceConvergenceState::Accepted,
                        },
                    )
                }
                ResizeTarget::Memory { total_mib } => {
                    let observed = response
                        .memory
                        .as_ref()
                        .expect("memory setter returns its accepted state");
                    (
                        ResizeTarget::Memory {
                            total_mib: observed.target_mib,
                        },
                        ResourceResizeStatus {
                            resource: ResourceKind::Memory,
                            requested: format!("{total_mib} MiB"),
                            actual: format!("{} MiB", observed.current_mib),
                            enforced: format!("{} MiB", observed.target_mib),
                            state: ResourceConvergenceState::Accepted,
                        },
                    )
                }
            };
            let id = resize_id.unwrap_or_else(|| format!("legacy-{}", new_runtime_boot_id()));
            state.resize.accepted(id, target, accepted, status);
        }
        if mutation && (response.ok || partial) {
            match state.revision.checked_add(1) {
                Some(revision) => state.revision = revision,
                None => {
                    state.lifecycle = RuntimeLifecycle::Retiring;
                    return control_error(
                        "revision_exhausted",
                        "runtime mutation revision is exhausted",
                    );
                }
            }
        }
        if configuration_change
            && response.ok
            && let Some(retention) = &mut state.retention
        {
            // Native setters clamp/round requests. Persist their accepted target, not the
            // caller's unbounded number and not guest convergence/plugged capacity.
            if let Some(source) = next_source.as_mut() {
                if let Some(memory) = response.memory {
                    source["resources"]["memory_mib"] = memory.target_mib.into();
                }
                if let Some(cpu) = response.cpu {
                    source["resources"]["cpus"] = cpu.enforced.into();
                }
            }
            if let Err(error) = retention.confirm(next_source) {
                // The revision already advanced because the effect happened. Preserve the pending
                // fence and report through the existing envelope, including to legacy JSON callers.
                return ControlResponse {
                    ok: false,
                    error_code: Some("configuration_outcome_unknown".into()),
                    error: Some(format!(
                        "change may have applied but configuration confirmation failed; \
                         outcome uncertain; the runtime remains running: {error}"
                    )),
                    // A Complete secret result otherwise takes precedence over ok=false in
                    // framed projection and would hide the failed durable confirmation.
                    secret_result: None,
                    ..response
                };
            }
        }
        // Failed operations retain the pending fence. In particular, a partial secret batch
        // cannot turn the previous confirmed configuration back into current evidence.
        response
    }

    fn handle_request(&self, request: ControlRequest) -> ControlResponse {
        let memory = |state: Option<msb_krun::VmMemoryState>| match state {
            Some(state) => ControlResponse {
                ok: true,
                memory: Some(MemoryControlState {
                    boot_mib: state.boot_mib,
                    target_mib: state.target_mib,
                    current_mib: state.current_mib,
                    max_mib: state.max_mib,
                }),
                ..Default::default()
            },
            None => control_error(
                "memory_resize_unavailable",
                "this VM booted without memory hotplug capacity",
            ),
        };
        let cpu = |state: Option<msb_krun::VmCpuState>| match state {
            Some(state) => ControlResponse {
                ok: true,
                cpu: Some(CpuControlState {
                    possible: state.possible,
                    requested_online: state.requested_online,
                    actual_online: state.actual_online,
                    enforced: state.enforced,
                }),
                ..Default::default()
            },
            None => control_error(
                "cpu_resize_unavailable",
                "this VM booted without CPU capacity",
            ),
        };

        match request {
            ControlRequest::Capabilities => ControlResponse {
                control_protocols: Some(vec!["json".into(), "cbor".into()]),
                ok: true,
                capabilities: Some(ControlCapabilities {
                    resize_operations: true,
                    configuration_capture: self.retention_db.is_some(),
                    configuration_block_capacity: self.retention_db.is_some(),
                    configuration_exec_limits: self.retention_db.is_some(),
                    configuration_freeze_resources: self.retention_db.is_some(),
                    configuration_storage: self.retention_db.is_some(),
                    cpu_resize: self.vm.cpu_resize_supported(),
                    memory_resize: self.vm.memory_resize_supported(),
                    secrets_update: self.secrets_update_supported(),
                    checkpoint_create: true,
                    disk_checkpoint_create: true,
                    branch_create: cfg!(any(unix, windows)),
                    optional_disk_integrity: true,
                    guest_flush_policy: true,
                    branch_memfd: cfg!(target_os = "linux"),
                    disk_compact: true,
                    disk_compact_owned: true,
                    root_disk_grow: true,
                    pause_resume: self.vm.clock_sync_supported(),
                }),
                ..Default::default()
            },
            ControlRequest::MemoryTarget { total_mib } => {
                if self.vm.set_memory_target_mib(total_mib).is_none() {
                    return memory(None);
                }
                memory(self.vm.memory_state())
            }
            ControlRequest::MemoryState => memory(self.vm.memory_state()),
            ControlRequest::CpuTarget { online } => {
                if self.vm.set_cpu_target(online).is_none() {
                    return cpu(None);
                }
                cpu(self.vm.cpu_state())
            }
            ControlRequest::CpuState => cpu(self.vm.cpu_state()),
            ControlRequest::SecretsUpdate { changes } => self.handle_secrets_update(changes),
            ControlRequest::CheckpointCreate { .. }
            | ControlRequest::DiskCheckpointCreate { .. }
            | ControlRequest::BranchCreate { .. }
            | ControlRequest::BranchCreateMemfd { .. }
            | ControlRequest::Pause
            | ControlRequest::PauseWithGuestFlush { .. }
            | ControlRequest::Resume
            | ControlRequest::PauseState
            | ControlRequest::DiskCompact { .. }
            | ControlRequest::RootDiskGrow { .. } => {
                unreachable!("checkpoint requests are handled by the executor lifecycle path")
            }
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

    #[cfg(feature = "net")]
    fn handle_secrets_update(&self, changes: Vec<SecretLiveChange>) -> ControlResponse {
        let changes = changes
            .into_iter()
            .map(|change| match change {
                SecretLiveChange::Rotate { name, value } => {
                    microsandbox_protocol::control::SecretChange::Rotate {
                        name,
                        value: microsandbox_protocol::control::SecretValue(value.0.clone()),
                    }
                }
                SecretLiveChange::Remove { name } => {
                    microsandbox_protocol::control::SecretChange::Remove { name }
                }
                SecretLiveChange::SetAllowedHosts { name, hosts } => {
                    microsandbox_protocol::control::SecretChange::SetAllowedHosts { name, hosts }
                }
            })
            .collect();
        let response = super::handler::apply_secret_changes(self.secrets.as_ref(), changes);
        ControlResponse {
            ok: response.json.ok,
            error: response.json.error,
            error_code: (!response.json.ok).then(|| {
                if self.secrets.is_some() {
                    "secrets_update_failed"
                } else {
                    "secrets_update_unavailable"
                }
                .into()
            }),
            secret_result: match response.framed {
                super::handler::Reply::Secrets(result) => Some(result),
                _ => None,
            },
            ..Default::default()
        }
    }

    #[cfg(not(feature = "net"))]
    fn handle_secrets_update(&self, _changes: Vec<SecretLiveChange>) -> ControlResponse {
        control_error(
            "network_support_unavailable",
            "this runtime was built without network support",
        )
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn retained_source_after(
    mut source: serde_json::Value,
    request: &ControlRequest,
) -> Option<serde_json::Value> {
    match request {
        ControlRequest::CpuTarget { online } => {
            *source.get_mut("resources")?.get_mut("cpus")? = (*online).into();
        }
        ControlRequest::MemoryTarget { total_mib } => {
            *source.get_mut("resources")?.get_mut("memory_mib")? = (*total_mib).into();
        }
        ControlRequest::RootDiskGrow { size_bytes } => {
            let image = source.get_mut("image")?.get_mut("Oci")?;
            if image
                .get("root_disk")
                .is_none_or(serde_json::Value::is_null)
            {
                image["root_disk"] = serde_json::json!({"kind": "managed"});
            }
            let root = image.get_mut("root_disk")?;
            if !matches!(root.get("kind")?.as_str()?, "managed" | "flat") {
                return None;
            }
            if size_bytes % (1024 * 1024) != 0 {
                return None;
            }
            root["size_mib"] = (size_bytes / (1024 * 1024)).into();
        }
        ControlRequest::SecretsUpdate { changes } => {
            if changes.is_empty() {
                return Some(source);
            }
            let secrets = source.get_mut("network")?.get_mut("secrets")?;
            let mut config: microsandbox_types::SecretsConfig =
                serde_json::from_value(secrets.clone()).ok()?;
            for change in changes {
                match change {
                    SecretLiveChange::Remove { name } => {
                        config.secrets.retain(|entry| entry.env_var != *name);
                    }
                    SecretLiveChange::SetAllowedHosts { name, hosts } => {
                        let entry = config
                            .secrets
                            .iter_mut()
                            .find(|entry| entry.env_var == *name)?;
                        entry.allowed_hosts = hosts
                            .iter()
                            .map(|host| microsandbox_types::HostPattern::parse(host))
                            .collect();
                    }
                    SecretLiveChange::Rotate { .. } => {
                        // Legacy control carries resolved values, not source-reference provenance.
                        // Never persist that plaintext as user-declared source or keep a stale
                        // reference. The source-aware mutation handoff must supply this evidence.
                        return None;
                    }
                }
            }
            *secrets = serde_json::to_value(config).ok()?;
        }
        _ => {}
    }
    Some(source)
}

fn unsupported_lifecycle_request(
    request: &ControlRequest,
    clock_sync: bool,
) -> Option<ControlResponse> {
    (!clock_sync && matches!(request, ControlRequest::Pause | ControlRequest::PauseWithGuestFlush { .. } | ControlRequest::Resume)).then(|| {
        control_error(
            "pause_resume_unavailable",
            "resident pause/resume requires a runtime and guest kernel with clock-only resume support",
        )
    })
}

fn new_runtime_boot_id() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    format!("boot_{}", hex::encode(bytes))
}

fn pause_response(state: &ExecutorState) -> ControlResponse {
    ControlResponse {
        ok: true,
        pause: Some(crate::control::PauseControlState {
            paused: state.user_pause.is_some(),
            recovery_required: state.lifecycle == RuntimeLifecycle::Quiesced
                && state.user_pause.is_none(),
            capture_unavailable: state
                .user_pause
                .as_ref()
                .and_then(|paused| paused.capture_unavailable.clone()),
        }),
        ..Default::default()
    }
}

fn checkpoint_response(
    result: Option<CheckpointResult>,
    ok: bool,
    error_code: Option<String>,
    error: Option<String>,
) -> ControlResponse {
    let checkpoint = result.map(|result| CheckpointControlState {
        configuration: result.configuration,
        checkpoint_id: result.checkpoint_id,
        checkpoint_root: result.checkpoint_root,
        path: result.path,
        memory_mode: match result.memory_mode {
            microsandbox_image::checkpoint::MemoryCaptureMode::Full => "full",
            microsandbox_image::checkpoint::MemoryCaptureMode::Incremental => "incremental",
        }
        .into(),
        memory_logical_bytes: result.memory_logical_bytes,
        memory_emitted_bytes: result.memory_emitted_bytes,
    });
    ControlResponse {
        ok,
        error,
        error_code,
        checkpoint,
        ..Default::default()
    }
}

fn persist_runtime_boot_id(runtime_dir: &Path, boot_id: &str) -> std::io::Result<()> {
    microsandbox_utils::private_file::create_private_dir_all(runtime_dir)?;
    let target = runtime_dir.join(RUNTIME_BOOT_ID_FILE);
    let temporary = unique_temporary_path(runtime_dir, RUNTIME_BOOT_ID_FILE);
    let mut file = microsandbox_utils::private_file::create_new(&temporary)?;
    file.write_all(boot_id.as_bytes())?;
    file.write_all(b"\n")?;
    // This file is diagnostic/live discovery, not a restart journal. Fencing uses the new
    // in-memory identity on every boot; atomic visibility is sufficient here.
    drop(file);
    crate::checkpoint::replace_file(&temporary, &target)?;
    Ok(())
}

fn unique_temporary_path(directory: &Path, stem: &str) -> PathBuf {
    directory.join(format!(
        ".{stem}.{}.{}.tmp",
        std::process::id(),
        rand::random::<u64>()
    ))
}

fn valid_control_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_CONTROL_ID_BYTES
        && id.bytes().all(|byte| byte.is_ascii_graphic())
}

fn fingerprint(envelope: &ControlEnvelope) -> Result<[u8; 32], String> {
    let bytes = microsandbox_protocol::wire::encode(envelope)
        .map_err(|_| "control request could not be encoded deterministically".to_string())?;
    Ok(Sha256::digest(bytes).into())
}

fn snapshot_state(state: &ExecutorState) -> RuntimeControlState {
    RuntimeControlState {
        runtime_boot_id: state.runtime_boot_id.clone(),
        revision: state.revision,
        lifecycle: state.lifecycle,
    }
}

fn remember_response(
    state: &mut ExecutorState,
    request_id: String,
    fingerprint: [u8; 32],
    response: ControlEnvelopeResponse,
) {
    while state.dedup.len() >= MAX_DEDUP_RESPONSES {
        if let Some(oldest) = state.dedup_order.pop_front() {
            state.dedup.remove(&oldest);
        }
    }
    state.dedup_order.push_back(request_id.clone());
    state.dedup.insert(
        request_id,
        DedupEntry {
            fingerprint,
            response,
        },
    );
}

fn envelope_error(
    state: &ExecutorState,
    request_id: String,
    code: &str,
    message: impl Into<String>,
) -> ControlEnvelopeResponse {
    ControlEnvelopeResponse {
        request_id,
        runtime: snapshot_state(state),
        response: control_error(code, message),
    }
}

fn control_error(code: &str, message: impl Into<String>) -> ControlResponse {
    ControlResponse {
        ok: false,
        error_code: Some(code.to_string()),
        error: Some(message.into()),
        ..Default::default()
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_projection_preserves_ceilings_and_does_not_invent_secret_provenance() {
        let source = serde_json::json!({
            "resources": {"cpus": 1, "memory_mib": 256, "max_cpus": 4, "max_memory_mib": 1024},
            "image": {"Oci": {"reference": "alpine"}}
        });
        let cpu = retained_source_after(source.clone(), &ControlRequest::CpuTarget { online: 2 })
            .unwrap();
        assert_eq!(cpu["resources"]["cpus"], 2);
        assert_eq!(cpu["resources"]["max_cpus"], 4);
        let memory = retained_source_after(
            source.clone(),
            &ControlRequest::MemoryTarget { total_mib: 512 },
        )
        .unwrap();
        assert_eq!(memory["resources"]["memory_mib"], 512);
        assert_eq!(memory["resources"]["max_memory_mib"], 1024);
        let disk = retained_source_after(
            source.clone(),
            &ControlRequest::RootDiskGrow {
                size_bytes: 8192 * 1024 * 1024,
            },
        )
        .unwrap();
        assert_eq!(disk["image"]["Oci"]["root_disk"]["kind"], "managed");
        assert_eq!(disk["image"]["Oci"]["root_disk"]["size_mib"], 8192);
        assert!(
            retained_source_after(source, &ControlRequest::SecretsUpdate { changes: vec![] })
                .is_some()
        );
    }

    #[test]
    fn unsupported_pause_and_resume_refuse_before_idempotent_mutation() {
        for request in [ControlRequest::Pause, ControlRequest::Resume] {
            let refused = unsupported_lifecycle_request(&request, false).unwrap();
            assert!(!refused.ok);
            assert_eq!(
                refused.error_code.as_deref(),
                Some("pause_resume_unavailable")
            );
            assert!(refused.pause.is_none());
            assert!(unsupported_lifecycle_request(&request, true).is_none());
        }
        // Observation remains safe without a kernel clock callback.
        assert!(unsupported_lifecycle_request(&ControlRequest::PauseState, false).is_none());
        assert!(unsupported_lifecycle_request(&ControlRequest::Capabilities, false).is_none());
    }

    #[test]
    fn control_ids_are_bounded_and_printable() {
        assert!(valid_control_id("request_42"));
        assert!(!valid_control_id(""));
        assert!(!valid_control_id("contains space"));
        assert!(!valid_control_id(&"x".repeat(MAX_CONTROL_ID_BYTES + 1)));
    }

    #[test]
    fn runtime_boot_identity_is_published_atomically() {
        let directory = tempfile::tempdir().unwrap();
        let first = new_runtime_boot_id();
        persist_runtime_boot_id(directory.path(), &first).unwrap();
        assert_eq!(
            std::fs::read_to_string(directory.path().join(RUNTIME_BOOT_ID_FILE)).unwrap(),
            format!("{first}\n")
        );

        let second = new_runtime_boot_id();
        persist_runtime_boot_id(directory.path(), &second).unwrap();
        assert_ne!(first, second);
        assert_eq!(
            std::fs::read_to_string(directory.path().join(RUNTIME_BOOT_ID_FILE)).unwrap(),
            format!("{second}\n")
        );
    }
}

#[cfg(all(test, unix))]
#[path = "resize_read_tests.rs"]
mod resize_read_tests;
