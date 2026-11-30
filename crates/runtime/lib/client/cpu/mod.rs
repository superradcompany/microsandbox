//! Host-side CPU/NUMA planning and durable reservations.

mod allocation;
mod host;
mod placement;
mod planner;
mod prepared;
mod topology;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

pub use host::reserve_supervised;
#[cfg(feature = "runner")]
pub(crate) use placement::acquire;
pub use placement::{CpuPlacementGuard, PlacementRequest};
pub use prepared::{PreparedCpuPlacement, PreparedNumaNode, PreparedNumaPlacement};
