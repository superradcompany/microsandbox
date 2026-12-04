//! Host-global pressure coordination for bounded block writeback.

mod admission;
#[cfg(target_os = "linux")]
pub mod channel;
#[cfg(not(feature = "runner"))]
mod limit;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

#[cfg(feature = "runner")]
pub(crate) use admission::acquire;
pub use admission::{WritebackPressureGuard, reserve_supervised_writeback};
#[cfg(target_os = "linux")]
pub use admission::{supervised_target, synchronize_supervised_backing};
