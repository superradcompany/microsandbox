//! Named-volume admission for persisted sandbox starts.

use std::fs::File;
use std::sync::Arc;

use microsandbox_db::DbWriteConnection;

use super::LocalContext;
use crate::MicrosandboxResult;
use crate::context::local::volume::lock_named_volume_mounts;
use crate::db::entity::sandbox as sandbox_entity;
use crate::sandbox::{SandboxConfig, SandboxStatus};
use crate::volume::lock_volume_name;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl LocalContext {
    /// Protect mount resolution until the committed Starting row blocks volume removal.
    pub(super) async fn claim_sandbox_start(
        &self,
        write_db: &DbWriteConnection,
        model: &sandbox_entity::Model,
        config: &SandboxConfig,
        named_volume_locks: Option<&[Arc<File>]>,
    ) -> MicrosandboxResult<bool> {
        // Modify owns its locks across both the requested start and rollback.
        let _owned_named_volume_locks = if named_volume_locks.is_none() {
            lock_named_volume_mounts(
                config,
                |name| async move { lock_volume_name(self, &name).await },
            )
            .await?
        } else {
            Vec::new()
        };
        self.resolve_named_volumes(config).await?;
        self.validate_start_state(config, &self.sandboxes_dir().join(&model.name))?;

        // A stopped edit can save a new configuration until this claim succeeds.
        Self::compare_and_set_sandbox_status_with_config(
            write_db,
            model.id,
            &[
                SandboxStatus::Created,
                SandboxStatus::Stopped,
                SandboxStatus::Crashed,
            ],
            SandboxStatus::Starting,
            Some(&model.config),
        )
        .await
    }
}
