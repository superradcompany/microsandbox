//! Per-run execution services. No database, allocator, host endpoint directory or global registry.

use std::fs::File;
use std::num::NonZero;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::net::{UnixDatagram, UnixListener};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use microsandbox_metrics::{ActivateSlot, MetricsRegistry, MetricsSlotWriter};

use crate::console::ConsoleSharedState;
use crate::cpu::PreparedCpuPlacement;
use crate::launch::RuntimeSupervisionConfig;
use crate::relay::AgentRelay;
use crate::writeback_channel::PressureReader;
use crate::{RuntimeError, RuntimeResult};

use super::bootstrap::ExecutionConfig;
use super::control::ControlContext;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Resources prepared by the supervisor for exactly one boot. Constructing this value does not
/// attest kernel confinement; the enforcing launcher must separately establish the boundary.
pub struct PreparedResources {
    /// Exact nonzero lineage and boot selected by the host.
    pub identity: RuntimeSupervisionConfig,
    /// Selected before the host committed the run; never recovered from guest-controlled state.
    pub command_policy: crate::prepared_launch::PreparedCommandPolicy,
    /// Host-persisted run identifier; never allocated by this runtime.
    pub run_id: i32,
    /// Host-visible runtime PID, which differs from getpid inside a PID namespace.
    pub host_pid: u32,
    /// Exact immutable bundle and policies validated before guest-facing initialization.
    pub jail_identity: Option<crate::prepared_launch::PreparedJailIdentity>,
    /// Resolved allocation, with no allocator directory or liveness lease.
    pub placement: PreparedCpuPlacement,
    /// Agent endpoint bound in unpublished host staging.
    pub agent: UnixListener,
    /// Control endpoint bound in unpublished host staging.
    pub control: UnixListener,
    /// Connected private notification socket; only the host may publish staged endpoints.
    pub activation: UnixDatagram,
    /// Isolated one-slot metrics object and the host's reserved generation, if sampling is enabled.
    pub metrics: Option<(File, u64)>,
    /// Explicit writeback authority; a missing coordinated reader cannot become fixed/unlimited.
    pub writeback: PreparedWriteback,
}

/// Distinguish intentionally disabled coordination from a missing required capability.
pub enum PreparedWriteback {
    /// No writable raw backing needs a controller.
    Disabled,
    /// Bounded per-disk policy without shared host-pool membership.
    Fixed,
    /// Shared host pool; stale publications reduce the target to minimal forward progress.
    Coordinated(File),
}

pub(super) struct PreparedRun {
    placement: PreparedCpuPlacement,
    metrics: Option<MetricsSlotWriter>,
    writeback: Option<msb_krun::WritebackLimit>,
    endpoints: Mutex<Option<(UnixListener, UnixDatagram)>>,
    identity: RuntimeSupervisionConfig,
    run_id: i32,
    host_pid: u32,
    jail_identity: Option<crate::prepared_launch::PreparedJailIdentity>,
}

pub(super) struct PreparedPublication {
    listener: UnixListener,
    activation: UnixDatagram,
    context: ControlContext,
    identity: RuntimeSupervisionConfig,
    run_id: i32,
    host_pid: u32,
    jail_identity: Option<crate::prepared_launch::PreparedJailIdentity>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl PreparedWriteback {
    fn maximum(&self, maximum: Option<u64>, has_raw_writers: bool) -> RuntimeResult<Option<u64>> {
        match self {
            Self::Disabled if maximum.is_none() || !has_raw_writers => Ok(None),
            Self::Disabled => Err(invalid(
                "prepared launch omitted required writeback control",
            )),
            Self::Coordinated(_) if !has_raw_writers => {
                Err(invalid("pressure capability has no admitted raw writer"))
            }
            _ => maximum
                .filter(|maximum| *maximum > 0)
                .map(Some)
                .ok_or_else(|| invalid("writeback capability has no admitted maximum")),
        }
    }
}

impl PreparedRun {
    pub(super) fn prepare(
        resources: PreparedResources,
        config: &ExecutionConfig,
        shared: Arc<ConsoleSharedState>,
        bulk_shared: Option<Arc<ConsoleSharedState>>,
    ) -> RuntimeResult<(Self, AgentRelay)> {
        if resources.run_id <= 0
            || resources.host_pid == 0
            || resources.host_pid > i32::MAX as u32
            || resources.identity.runtime_boot_id == [0; 16]
            || resources.identity.sandbox_lineage_id == [0; 16]
            || config.runtime_supervision != Some(resources.identity)
            || !crate::log_spool::is_sealed_installed()
        {
            return Err(invalid(
                "prepared bootstrap is missing its admitted boot resources",
            ));
        }
        resources
            .placement
            .validate(
                config.vm.max_cpus.max(config.vm.vcpus),
                config.vm.memory_mib,
                config.vm.max_memory_mib.max(config.vm.memory_mib),
            )
            .map_err(RuntimeError::Custom)?;
        crate::runtime_capability::validate_unix_stream_listener(resources.control.as_fd())?;
        // A connected per-run notification socket has no pathname authority and cannot block
        // VM startup indefinitely when the host disappears or stops receiving.
        resources.activation.peer_addr()?;
        resources.activation.set_nonblocking(true)?;
        let relay = AgentRelay::new_prebound_deferred(
            &config.agent_sock_path,
            resources.agent,
            shared,
            bulk_shared,
        )?;
        let mut relay = if resources.jail_identity.is_some() {
            relay.with_framed_only_transport()
        } else {
            relay
        };
        if let Some(limits) = resources.command_policy.exec_limits {
            let limits = limits.0;
            if config.vm.bootstrap.exec_limits != Some(limits) {
                return Err(invalid(
                    "prepared guest bootstrap disagrees with admitted execution limits",
                ));
            }
            relay.required_exec_limits = Some(limits);
        }
        let boot_id = format!("boot_{}", hex::encode(resources.identity.runtime_boot_id));
        relay.install_command_bindings(resources.command_policy.bindings, &boot_id);
        let metrics = match (config.metrics_sample_interval_ms, resources.metrics) {
            (None, None) => None,
            (Some(_), Some((file, generation))) => {
                let registry = MetricsRegistry::from_isolated(file)
                    .map_err(|error| invalid(&format!("isolated metrics: {error}")))?;
                Some(
                    registry
                        .activate_writer(ActivateSlot {
                            slot: 0,
                            generation,
                            run_id: resources.run_id,
                            pid: resources.host_pid as i32,
                            started_at: chrono::Utc::now(),
                        })
                        .map_err(|error| invalid(&format!("activate isolated metrics: {error}")))?,
                )
            }
            _ => {
                return Err(invalid(
                    "prepared metrics capability and sampling policy disagree",
                ));
            }
        };
        let writeback = resources
            .writeback
            .maximum(
                config.vm.block_writeback_limit_bytes,
                !super::vm::writeback_limited_disk_paths(&config.vm)?.is_empty(),
            )?
            .map(msb_krun::WritebackLimit::new);
        if let PreparedWriteback::Coordinated(file) = resources.writeback {
            let maximum = config
                .vm
                .block_writeback_limit_bytes
                .filter(|maximum| *maximum > 0)
                .ok_or_else(|| invalid("pressure capability has no admitted writeback maximum"))?;
            let reader = PressureReader::adopt(file, resources.identity.runtime_boot_id, maximum)?;
            let limit = writeback.as_ref().expect("maximum just validated").clone();
            limit.set_target_bytes(reader.target_bytes())?;
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_millis(250));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    interval.tick().await;
                    // A stale/disconnected publisher gives a one-byte target, not unlimited I/O.
                    if let Err(error) = limit.set_target_bytes(reader.target_bytes()) {
                        let _ = limit.set_target_bytes(1);
                        tracing::warn!(%error, "prepared pressure update failed closed");
                    }
                }
            });
        }
        Ok((
            Self {
                placement: resources.placement,
                metrics,
                writeback,
                endpoints: Mutex::new(Some((resources.control, resources.activation))),
                identity: resources.identity,
                run_id: resources.run_id,
                host_pid: resources.host_pid,
                jail_identity: resources.jail_identity,
            },
            relay,
        ))
    }

    pub(super) fn placement(&self) -> PreparedCpuPlacement {
        self.placement.clone()
    }

    pub(super) fn writeback_limit(&self) -> Option<msb_krun::WritebackLimit> {
        self.writeback.clone()
    }

    pub(super) fn metrics_reserved(&self) -> bool {
        self.metrics.is_some()
    }

    pub(super) fn activate_metrics(
        &self,
        _interval: Option<NonZero<u64>>,
    ) -> Option<MetricsSlotWriter> {
        self.metrics.clone()
    }

    pub(super) fn prepare_control(
        &self,
        context: ControlContext,
    ) -> RuntimeResult<PreparedPublication> {
        let (listener, activation) = self
            .endpoints
            .lock()
            .map_err(|_| invalid("prepared endpoint state is poisoned"))?
            .take()
            .ok_or_else(|| invalid("prepared endpoints already consumed"))?;
        Ok(PreparedPublication {
            listener,
            activation,
            context,
            identity: self.identity,
            run_id: self.run_id,
            host_pid: self.host_pid,
            jail_identity: self.jail_identity,
        })
    }
}

impl PreparedPublication {
    pub(super) fn publish(self, relay: &mut AgentRelay) -> RuntimeResult<()> {
        relay.bind_public_endpoint()?;
        // Unlike legacy direct mode, failure is fatal: a prepared runtime must not acknowledge
        // activation without the exact control endpoint required by host recovery.
        super::control::spawn_prebound_control_listener(self.listener, self.context)?;
        let packet = crate::prepared_launch::activation_receipt(
            self.run_id,
            self.identity.runtime_boot_id,
            self.host_pid,
            self.jail_identity.as_ref(),
        );
        if !notify_activation(&self.activation, &packet)? {
            // The durable admission permit already authorized this exact boot. A missing host
            // cannot revoke it by losing the notification socket. Keep only the staged endpoints:
            // replacement-host recovery still verifies the exact process and control boot before
            // publishing them. Listener/relay setup failures above remain fatal.
            tracing::warn!("prepared activation notification lost; awaiting host recovery");
        }
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn notify_activation(activation: &UnixDatagram, packet: &[u8]) -> RuntimeResult<bool> {
    // A single bounded, nonblocking hint cannot stall guest startup while the host is down.
    // It never authorizes the runtime to publish a pathname or choose an unprepared fallback.
    let written = unsafe {
        libc::send(
            activation.as_raw_fd(),
            packet.as_ptr().cast(),
            packet.len(),
            libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
        )
    };
    if written == packet.len() as isize {
        return Ok(true);
    }
    if written < 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::WouldBlock
            || matches!(error.raw_os_error(), Some(libc::ECONNREFUSED | libc::EPIPE))
        {
            return Ok(false);
        }
        return Err(error.into());
    }
    Err(invalid("short prepared activation notification"))
}

fn invalid(message: &str) -> RuntimeError {
    RuntimeError::Custom(message.into())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lost_activation_notification_does_not_revoke_an_admitted_boot() {
        let (runtime, host) = UnixDatagram::pair().unwrap();
        let packet = crate::prepared_launch::activation_ready(7, [8; 16], 9);
        assert!(notify_activation(&runtime, &packet).unwrap());
        let mut observed = [0; 32];
        assert_eq!(host.recv(&mut observed).unwrap(), packet.len());
        assert_eq!(observed, packet);
        drop(host);
        assert!(!notify_activation(&runtime, &packet).unwrap());

        // A malformed handoff is not an outage. In particular an unconnected socket must fail.
        let unconnected = UnixDatagram::unbound().unwrap();
        assert!(notify_activation(&unconnected, &packet).is_err());
    }

    #[test]
    fn writeback_handoff_cannot_disable_an_admitted_raw_writer_limit() {
        assert!(
            PreparedWriteback::Disabled
                .maximum(Some(4096), true)
                .is_err()
        );
        assert_eq!(
            PreparedWriteback::Disabled.maximum(None, true).unwrap(),
            None
        );
        assert_eq!(
            PreparedWriteback::Disabled
                .maximum(Some(4096), false)
                .unwrap(),
            None
        );
        assert!(PreparedWriteback::Fixed.maximum(None, true).is_err());
        assert!(PreparedWriteback::Fixed.maximum(Some(0), true).is_err());
        assert_eq!(
            PreparedWriteback::Fixed.maximum(Some(4096), true).unwrap(),
            Some(4096)
        );
    }
}
