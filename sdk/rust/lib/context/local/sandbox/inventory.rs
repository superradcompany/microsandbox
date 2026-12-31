//! Assemble local sandbox records for inventory and lifecycle callers.

use std::sync::Arc;

use microsandbox_db::pool::DbPools;

use super::{LocalContext, RuntimeReconciliationError};
use crate::MicrosandboxResult;
use crate::context::Context;
use crate::db::entity::sandbox as sandbox_entity;
use crate::sandbox::{SandboxRecord, pause};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

pub(super) struct SandboxInventoryRow {
    pub(super) model: sandbox_entity::Model,
    pub(super) runtime: RuntimeInspection,
}

pub(super) enum RuntimeInspection {
    Available {
        pid: Option<i32>,
    },
    #[cfg(windows)]
    AccessDenied,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SandboxInventoryRow {
    pub(super) async fn into_record(
        mut self,
        local: &LocalContext,
        backend: Arc<dyn Context>,
    ) -> SandboxRecord {
        let pid = match self.runtime {
            RuntimeInspection::Available { pid } => {
                self.model.status =
                    pause::projected_status(local, &self.model.name, self.model.status).await;
                pid
            }
            #[cfg(windows)]
            RuntimeInspection::AccessDenied => None,
        };
        SandboxRecord::from_local_model(backend, self.model, pid)
    }
}

impl LocalContext {
    /// Fetch a record for a lifecycle decision that requires observable runtime state.
    #[cfg(windows)]
    pub(crate) async fn get_for_lifecycle(
        &self,
        backend: Arc<dyn Context>,
        name: &str,
        expected_id: i32,
    ) -> MicrosandboxResult<SandboxRecord> {
        self.recover_replacement_for_lookup(name).await?;
        let (model, pid) = self.sandbox_handle_state(name, Some(expected_id)).await?;
        let row = SandboxInventoryRow {
            model,
            runtime: RuntimeInspection::Available { pid },
        };
        Ok(row.into_record(self, backend).await)
    }

    /// List and lookup can return the catalog row when Windows denies process observation.
    pub(super) async fn inspect_sandbox_runtime(
        &self,
        pools: &DbPools,
        sandbox: sandbox_entity::Model,
    ) -> MicrosandboxResult<SandboxInventoryRow> {
        let run_dir = self.config().run_dir();
        let sandboxes_dir = self.config().sandboxes_dir();
        let result = Self::reconcile_sandbox_runtime(
            pools,
            sandbox,
            Some((&run_dir, &sandboxes_dir)),
            false,
        )
        .await;

        match result {
            Ok(model) => Ok(SandboxInventoryRow {
                model,
                runtime: RuntimeInspection::Available { pid: None },
            }),
            #[cfg(windows)]
            Err(RuntimeReconciliationError::AccessDenied(model, error)) => {
                tracing::warn!(sandbox = %model.name, %error, "could not verify the recorded runtime process");
                Ok(SandboxInventoryRow {
                    model: *model,
                    runtime: RuntimeInspection::AccessDenied,
                })
            }
            Err(RuntimeReconciliationError::Other(error)) => Err(error),
        }
    }
}
