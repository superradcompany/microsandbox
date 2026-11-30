//! CPU/NUMA preparation outside the supervised runtime and without the VM engine.

use std::path::Path;

use microsandbox_db::DbWriteConnection;
use microsandbox_db::reservation::ReservationOwner;
use microsandbox_types::{CpuPlacement, MemoryPlacement, NumaPlacement};

use super::{CpuPlacementGuard, PlacementRequest, allocation, topology};
use crate::RuntimeResult;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Reserve placement for an exact supervised boot without a process-held liveness lease.
///
/// The host must persist the run and supervised lineage before calling. This API does not launch
/// anything or attest confinement. Drop does not release capacity; terminal host reconciliation
/// must retire the corresponding durable reservation. Database/identity failures are fatal, not
/// permission to launch without coordination. Direct mode continues using its existing acquire.
pub async fn reserve_supervised(
    db: &DbWriteConnection,
    owner: ReservationOwner,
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
    let topology = topology::discover()?;
    let (lease, resolved, _) = allocation::acquire_with_owner(
        db,
        owner.run_id,
        lease_dir,
        &topology,
        request,
        Some(owner),
    )
    .await?;
    Ok(CpuPlacementGuard {
        lease: Some(lease),
        resolved: Some(resolved),
    })
}
