//! Topology-aware cooperative host CPU placement.

#[cfg(feature = "runner")]
use std::path::Path;
#[cfg(feature = "runner")]
use std::time::Instant;

use microsandbox_db::DbWriteConnection;
use microsandbox_types::{CpuPlacement, PlacementProfile};
#[cfg(feature = "runner")]
use microsandbox_types::{MemoryPlacement, NumaPlacement};

#[cfg(feature = "runner")]
use super::topology;
use super::{allocation, planner};
use crate::RuntimeResult;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Process-held placement reservation and resolved vCPU target map.
pub struct CpuPlacementGuard {
    pub(super) lease: Option<allocation::AllocationLease>,
    pub(super) resolved: Option<planner::ResolvedPlacement>,
}

/// Effective CPU and memory capacity requested from the host placement planner.
#[derive(Clone, Copy, Debug)]
pub struct PlacementRequest {
    /// Requested CPU placement policy.
    pub policy: CpuPlacement,
    /// Maximum vCPU count, including future hotplug.
    pub max_vcpus: u8,
    /// Initial guest memory in MiB.
    pub boot_memory_mib: u32,
    /// Maximum guest memory in MiB, including future hotplug.
    pub max_memory_mib: u32,
    /// Optional NUMA and memory-placement requirements.
    pub profile: Option<PlacementProfile>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl CpuPlacementGuard {
    /// Exact host reservation identity. None identifies inherited/direct placement, not an
    /// authorization to release another run's capacity. Runtime bootstrap never receives it.
    pub fn reservation_owner(&self) -> Option<microsandbox_db::reservation::ReservationOwner> {
        self.lease.as_ref().and_then(|lease| lease.owner)
    }

    /// Host-only catalog allocation identifier retained for exact-run reconciliation.
    pub fn allocation_id(&self) -> Option<&str> {
        self.lease
            .as_ref()
            .map(|lease| lease.allocation_id.as_str())
    }
    /// Reconciles tentative coordination rows with placement confirmed by libkrun's startup
    /// barrier. Successful vCPU pins remain reserved; inherited vCPUs and memory fallbacks stop
    /// consuming cooperative capacity.
    #[cfg(feature = "runner")]
    pub(crate) async fn reconcile(
        &self,
        db: &DbWriteConnection,
        report: &msb_krun::PlacementReport,
    ) -> RuntimeResult<()> {
        if let Some(lease) = &self.lease {
            lease.reconcile(db, report).await?;
        }
        Ok(())
    }

    /// Returns the policy selected by the host planner.
    pub fn resolved_policy(&self) -> Option<CpuPlacement> {
        self.resolved.as_ref().map(|resolved| resolved.resolved)
    }

    /// Removes coordination state and releases the process-held lease.
    pub async fn release(&self, db: &DbWriteConnection) -> RuntimeResult<()> {
        if let Some(lease) = &self.lease {
            lease.release(db).await?;
        }
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Resolves and reserves host placement for a sandbox run.
#[cfg(feature = "runner")]
pub(crate) async fn acquire(
    db: &DbWriteConnection,
    run_id: i32,
    lease_dir: &Path,
    request: PlacementRequest,
) -> RuntimeResult<CpuPlacementGuard> {
    if request.policy == CpuPlacement::Inherit
        && request.profile.is_none_or(|profile| {
            matches!(profile.numa, NumaPlacement::Inherit)
                && matches!(profile.memory, MemoryPlacement::Inherit)
        })
    {
        return Ok(CpuPlacementGuard {
            lease: None,
            resolved: None,
        });
    }

    let strict = request
        .profile
        .is_some_and(|profile| matches!(profile.numa, NumaPlacement::StrictSingle));
    let started = Instant::now();
    let topology = match topology::discover() {
        Ok(topology) => topology,
        Err(error) if !strict => {
            tracing::warn!(
                requested = %request.policy,
                %error,
                "host placement unavailable; inheriting host CPU and memory policy"
            );
            return Ok(CpuPlacementGuard {
                lease: None,
                resolved: None,
            });
        }
        Err(error) => return Err(error),
    };
    let (lease, resolved, replans) =
        match allocation::acquire(db, run_id, lease_dir, &topology, request).await {
            Ok(allocation) => allocation,
            Err(error) if !strict => {
                tracing::warn!(
                    requested = %request.policy,
                    %error,
                    "host placement coordination failed; inheriting host CPU and memory policy"
                );
                return Ok(CpuPlacementGuard {
                    lease: None,
                    resolved: None,
                });
            }
            Err(error) => return Err(error),
        };
    let fallback = resolved.fallback.map(|fallback| match fallback {
        planner::PlacementFallback::PreferSingleCapacity => "prefer-single-capacity",
        planner::PlacementFallback::FollowCpuCrossNode => "follow-cpu-cross-node",
        planner::PlacementFallback::FollowCpuMemoryCapacity => "follow-cpu-memory-capacity",
    });
    if let Some(reason) = fallback {
        tracing::warn!(
            requested = %request.policy,
            reason,
            "placement preference could not be honored; inheriting host NUMA and memory policy"
        );
    }
    tracing::info!(
        requested = %request.policy,
        resolved = %resolved.resolved,
        enforcement = "pending-os-acknowledgement",
        max_vcpus = request.max_vcpus,
        replans,
        elapsed_us = started.elapsed().as_micros(),
        "CPU placement acquired"
    );

    Ok(CpuPlacementGuard {
        lease: Some(lease),
        resolved: Some(resolved),
    })
}
