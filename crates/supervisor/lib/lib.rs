//! Durable home-wide supervisor process and lifecycle coordinator.

#![warn(missing_docs)]

mod error;
mod identity;
mod inputs;
mod isolation;
mod reconcile;
mod server;
mod store;
#[cfg(test)]
mod test_home;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

pub use error::{SupervisorServiceError, SupervisorServiceResult};
pub use identity::{
    new_client_instance_id, new_operation_id, new_supervisor_instance_id, new_supervisor_request_id,
};
pub use inputs::{BorrowedTransientInputs, TransientInputLeases};
pub use reconcile::{
    BackendEffectExecutor, EffectProgressReporter, Reconciler, SupervisorEffectExecutor,
};
pub use server::{SupervisorServer, supervisor_home_digest, supervisor_socket_path};
pub use store::{
    AcceptedMutation, ClaimedCleanup, ClaimedOperation, CleanupResolution, ExecutedEffect,
    MonitoredRuntime, ObservedChildRuntime, ObservedRuntime, RetainedCatalogBatch, SupervisorStore,
};
