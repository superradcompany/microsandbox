//! Live CPU and memory resize operations for `unkernel` sandboxes.

use std::sync::atomic::Ordering;

use microsandbox_protocol::control::{ControlError, CpuState, MemoryState};
use microsandbox_protocol::resize::{
    MAX_RETAINED_RESIZES, ResizeObservation, ResizeOperation, ResizeOutcome, ResizeRequest,
    ResizeResponse, ResizeTarget, ResizeTracking,
};
use microsandbox_types::modify::{ResourceConvergenceState, ResourceKind, ResourceResizeStatus};

use super::handler::UnkernelControlHandler;
use crate::backend::WorkerResizeError;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl UnkernelControlHandler {
    pub(super) fn memory_state(&self) -> MemoryState {
        let target = u64::from(self.target_memory_mib.load(Ordering::Acquire));
        let current = u64::from(self.actual_memory_mib.load(Ordering::Acquire));
        MemoryState {
            boot_mib: u64::from(self.boot_memory_mib),
            target_mib: target,
            current_mib: current,
            max_mib: u64::from(self.max_memory_mib),
        }
    }

    pub(super) fn cpu_state(&self) -> CpuState {
        let target = u32::from(self.target_vcpus.load(Ordering::Acquire));
        let actual = u32::from(self.actual_vcpus.load(Ordering::Acquire));
        CpuState {
            possible: u32::from(self.max_vcpus),
            requested_online: target,
            actual_online: actual,
            enforced: actual,
        }
    }

    pub(super) fn apply_cpu_target(&self, online: u32) -> Result<CpuState, String> {
        let max = u32::from(self.max_vcpus);
        if online == 0 || online > max {
            return Err(format!(
                "requested online CPUs {online} outside boot capacity 1..={max}"
            ));
        }
        let applied = if let Some(worker) = &self.worker_client {
            match worker.set_cpus_checked(online) {
                Ok(actual) => actual,
                Err(WorkerResizeError { message, actual }) => {
                    if let Some(actual) = actual.and_then(|v| u8::try_from(v).ok())
                        && actual >= 1
                        && actual <= self.max_vcpus
                    {
                        self.actual_vcpus.store(actual, Ordering::Release);
                    }
                    return Err(message);
                }
            }
        } else {
            online
        };
        let applied_u8 = u8::try_from(applied).unwrap_or(self.max_vcpus);
        self.target_vcpus.store(applied_u8, Ordering::Release);
        self.actual_vcpus.store(applied_u8, Ordering::Release);
        Ok(self.cpu_state())
    }

    pub(super) fn apply_memory_target(&self, total_mib: u64) -> Result<MemoryState, String> {
        let max = u64::from(self.max_memory_mib);
        if total_mib == 0 || total_mib > max {
            return Err(format!(
                "requested memory {total_mib} MiB outside boot capacity 1..={max} MiB"
            ));
        }
        let applied = if let Some(worker) = &self.worker_client {
            match worker.set_memory_checked(total_mib) {
                Ok(actual) => actual,
                Err(WorkerResizeError { message, actual }) => {
                    if let Some(actual) = actual.and_then(|v| u32::try_from(v).ok())
                        && actual >= 1
                        && actual <= self.max_memory_mib
                    {
                        // Preserve requested `target_memory_mib` on rejection so source config
                        // and descendant checkpoints stay consistent when boot ballooning fell
                        // short of the requested size, while keeping actual/metrics accurate.
                        self.actual_memory_mib.store(actual, Ordering::Release);
                        self.shared_memory_limit_bytes.store(
                            u64::from(actual).saturating_mul(1024 * 1024),
                            Ordering::Release,
                        );
                    }
                    return Err(message);
                }
            }
        } else {
            total_mib
        };
        let applied_u32 = u32::try_from(applied).unwrap_or(self.max_memory_mib);
        self.target_memory_mib.store(applied_u32, Ordering::Release);
        self.actual_memory_mib.store(applied_u32, Ordering::Release);
        self.shared_memory_limit_bytes.store(
            u64::from(applied_u32).saturating_mul(1024 * 1024),
            Ordering::Release,
        );
        Ok(self.memory_state())
    }

    pub(super) fn resize_tracking(&self) -> ResizeTracking {
        ResizeTracking {
            runtime_boot_id: self.runtime_boot_id.clone(),
            max_retained: MAX_RETAINED_RESIZES,
            paired_targets: true,
        }
    }

    pub(super) fn record_resize_op(&self, target: ResizeTarget) -> ResizeOperation {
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

    pub(super) fn handle_resize_request(
        &self,
        request: ResizeRequest,
    ) -> Result<ResizeResponse, ControlError> {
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
                let prev_actual_cpus_u32 = u32::from(prev_actual_cpus);
                let prev_actual_mem_u64 = u64::from(prev_actual_mem);
                let (applied_cpu, applied_mem) = if total_mib >= prev_actual_mem_u64 {
                    let applied_cpu = self
                        .apply_cpu_target(online)
                        .map_err(|msg| ControlError::rejected("invalid_request", &msg))?;
                    let applied_mem = match self.apply_memory_target(total_mib) {
                        Ok(state) => state,
                        Err(msg) => {
                            if applied_cpu.actual_online != prev_actual_cpus_u32
                                && let Err(rollback_err) =
                                    self.apply_cpu_target(prev_actual_cpus_u32)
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
                            if applied_mem.current_mib != prev_actual_mem_u64
                                && let Err(rollback_err) =
                                    self.apply_memory_target(prev_actual_mem_u64)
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
}
