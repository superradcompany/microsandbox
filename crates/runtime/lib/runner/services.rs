//! Closed dispatch between legacy ambient host services and prepared per-run capabilities.

use std::num::NonZero;
use std::sync::Arc;

use microsandbox_db::entity::run::TerminationReason;
use microsandbox_metrics::MetricsSlotWriter;

use crate::RuntimeResult;
use crate::console::ConsoleSharedState;
use crate::cpu::PreparedCpuPlacement;
use crate::relay::AgentRelay;

use super::bootstrap::{ExecutionConfig, HostConfig};
use super::control::ControlContext;
use super::host::{HostRun, RestoreEndpointPublication};
#[cfg(target_os = "linux")]
use super::prepared::{PreparedPublication, PreparedResources, PreparedRun};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

pub(super) enum RunBootstrap {
    Direct(Box<HostConfig>),
    #[cfg(target_os = "linux")]
    Prepared(Box<PreparedResources>),
}

pub(super) enum RunServices {
    Direct(Box<HostRun>),
    #[cfg(target_os = "linux")]
    Prepared(Box<PreparedRun>),
}

pub(super) enum EndpointPublication {
    Direct(RestoreEndpointPublication),
    #[cfg(target_os = "linux")]
    Prepared(PreparedPublication),
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl RunBootstrap {
    /// The complete source belongs only to the direct host. Prepared recipes cannot supply it.
    pub(super) fn take_direct_source(&mut self) -> Option<crate::retention::RetentionSource> {
        match self {
            Self::Direct(host) => host.retention_source.take(),
            #[cfg(target_os = "linux")]
            Self::Prepared(_) => None,
        }
    }
    pub(super) fn is_direct(&self) -> bool {
        matches!(self, Self::Direct(_))
    }

    pub(super) fn host_pid(&self) -> crate::RuntimeResult<u32> {
        let pid = match self {
            Self::Direct(_) => std::process::id(),
            #[cfg(target_os = "linux")]
            Self::Prepared(resources) => resources.host_pid,
        };
        // PID 1 inside a private PID namespace is not the identity the SDK may wait/signal.
        // The trusted launch handoff supplies the outer PID; this range check is not attestation.
        if pid == 0 || pid > i32::MAX as u32 {
            return Err(crate::RuntimeError::Custom(
                "invalid host runtime PID".into(),
            ));
        }
        Ok(pid)
    }
}

impl RunServices {
    pub(super) async fn begin_retention(
        &self,
    ) -> RuntimeResult<
        Option<(
            crate::retention::RetentionJournal,
            microsandbox_db::DbWriteConnection,
        )>,
    > {
        match self {
            Self::Direct(host) => host.begin_retention().await.map(Some),
            #[cfg(target_os = "linux")]
            Self::Prepared(_) => Ok(None),
        }
    }
    pub(super) async fn prepare(
        bootstrap: RunBootstrap,
        execution: &mut ExecutionConfig,
        retention_source: Option<&crate::retention::RetentionSource>,
        boot_id: &str,
        pid: u32,
        shared: Arc<ConsoleSharedState>,
        bulk_shared: Option<Arc<ConsoleSharedState>>,
    ) -> RuntimeResult<(Self, AgentRelay)> {
        match bootstrap {
            RunBootstrap::Direct(host) => {
                let (host, relay) = HostRun::prepare(
                    *host,
                    execution,
                    retention_source,
                    boot_id,
                    pid,
                    shared,
                    bulk_shared,
                )
                .await?;
                Ok((Self::Direct(Box::new(host)), relay))
            }
            #[cfg(target_os = "linux")]
            RunBootstrap::Prepared(resources) => {
                let (run, relay) =
                    PreparedRun::prepare(*resources, execution, shared, bulk_shared)?;
                Ok((Self::Prepared(Box::new(run)), relay))
            }
        }
    }

    #[cfg(all(unix, feature = "net"))]
    pub(super) fn policy_recording(&self) -> Option<Arc<super::policy_recording::PolicyRecording>> {
        match self {
            Self::Direct(host) => host.policy_recording(),
            #[cfg(target_os = "linux")]
            Self::Prepared(_) => None,
        }
    }

    pub(super) fn placement(&self) -> PreparedCpuPlacement {
        match self {
            Self::Direct(host) => host.placement(),
            #[cfg(target_os = "linux")]
            Self::Prepared(run) => run.placement(),
        }
    }

    pub(super) fn writeback_limit(&self) -> Option<msb_krun::WritebackLimit> {
        match self {
            Self::Direct(host) => host.writeback_limit(),
            #[cfg(target_os = "linux")]
            Self::Prepared(run) => run.writeback_limit(),
        }
    }

    pub(super) fn activate_metrics(
        &self,
        interval: Option<NonZero<u64>>,
    ) -> Option<MetricsSlotWriter> {
        match self {
            Self::Direct(host) => host.activate_metrics(interval),
            #[cfg(target_os = "linux")]
            Self::Prepared(run) => run.activate_metrics(interval),
        }
    }

    pub(super) fn metrics_reserved(&self) -> bool {
        match self {
            Self::Direct(host) => host.metrics_reserved(),
            #[cfg(target_os = "linux")]
            Self::Prepared(run) => run.metrics_reserved(),
        }
    }

    pub(super) async fn prepare_control(
        &self,
        context: ControlContext,
        restored: bool,
    ) -> RuntimeResult<Option<EndpointPublication>> {
        match self {
            Self::Direct(host) => host
                .prepare_control(context, restored)
                .await
                .map(|publication| publication.map(EndpointPublication::Direct)),
            #[cfg(target_os = "linux")]
            Self::Prepared(run) => Ok(Some(EndpointPublication::Prepared(
                run.prepare_control(context)?,
            ))),
        }
    }

    pub(super) async fn reconcile_placement(
        &self,
        report: &msb_krun::PlacementReport,
    ) -> RuntimeResult<()> {
        match self {
            Self::Direct(host) => {
                host.reconcile_placement(report).await?;
            }
            #[cfg(target_os = "linux")]
            Self::Prepared(_) => {}
        }
        // A prepared runtime cannot reduce its host reservation based on its own report. The
        // host conservatively retains the admitted assignment until independently reconciled.
        Ok(())
    }

    pub(super) async fn mark_failed(&self) -> RuntimeResult<()> {
        match self {
            Self::Direct(host) => {
                host.mark_failed().await?;
            }
            #[cfg(target_os = "linux")]
            Self::Prepared(_) => {}
        }
        // Prepared failures are conveyed by startup/terminal receipts. Only the launcher can
        // update the catalog after observing exact process termination and backing ownership.
        Ok(())
    }

    pub(super) async fn release_allocations(&self, context: &'static str) {
        match self {
            Self::Direct(host) => {
                host.release_allocations(context).await;
            }
            #[cfg(target_os = "linux")]
            Self::Prepared(_) => {}
        }
    }

    pub(super) fn release_reserved_metrics(&self) {
        match self {
            Self::Direct(host) => {
                host.release_reserved_metrics();
            }
            #[cfg(target_os = "linux")]
            Self::Prepared(_) => {}
        }
    }

    pub(super) fn cleanup_endpoints(&self) -> std::io::Result<()> {
        match self {
            Self::Direct(host) => {
                host.cleanup_endpoints()?;
            }
            #[cfg(target_os = "linux")]
            Self::Prepared(_) => {}
        }
        // Closing runtime listeners is not authority to unlink host-visible names.
        Ok(())
    }

    pub(super) fn start_maintenance(&self, runtime: &tokio::runtime::Runtime) {
        match self {
            Self::Direct(host) => {
                host.start_maintenance(runtime);
            }
            #[cfg(target_os = "linux")]
            Self::Prepared(_) => {}
        }
    }

    pub(super) async fn finish(&self, reason: TerminationReason, exit_code: i32) {
        match self {
            Self::Direct(host) => {
                host.finish(reason, exit_code).await;
            }
            #[cfg(target_os = "linux")]
            Self::Prepared(_) => {}
        }
        // The engine synchronizes its terminal receipt before entering this method. For a
        // prepared run, that observation is not permission to release host-owned resources.
    }
}

impl EndpointPublication {
    pub(super) fn publish(self, relay: &mut AgentRelay) -> RuntimeResult<()> {
        match self {
            Self::Direct(publication) => publication.publish(relay),
            #[cfg(target_os = "linux")]
            Self::Prepared(publication) => publication.publish(relay),
        }
    }
}
