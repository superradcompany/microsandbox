//! Local backend secret-store and catalog-identity accessors.

use microsandbox_utils::SECRETS_SUBDIR;

use super::{LocalContext, snapshot};
use crate::{
    MicrosandboxResult,
    secret_store::{
        LocalManagedSecrets, SecretMigrationOptions, SecretMigrationReport, SecretStore,
        SecretStoreStatus,
    },
};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl LocalContext {
    /// Inspect the active host secret-store backend and where its selection came from.
    pub fn secret_store_status(&self) -> MicrosandboxResult<SecretStoreStatus> {
        self.config_sources().secret_store_status()
    }

    /// Configured host secret store scoped to `<home>/secrets/`.
    pub(crate) fn secret_store(&self) -> MicrosandboxResult<SecretStore> {
        let status = self.secret_store_status()?;
        SecretStore::for_mode_with_secrets_dir(
            status.mode,
            self.config().home().join(SECRETS_SUBDIR),
        )
    }

    /// Coordinator for SDK-managed sandbox secrets bound to this local context.
    pub(crate) const fn managed_secrets(&self) -> LocalManagedSecrets<'_> {
        LocalManagedSecrets::new(self)
    }

    /// Migrate legacy plaintext sandbox secrets stored in this local catalog into the host secret
    /// store.
    ///
    /// Already-migrated references, environment references, and user-owned store references are
    /// left untouched. Set `options.dry_run` to preview eligible rows without modifying the store
    /// or SQLite.
    pub async fn migrate_secrets(
        &self,
        options: &SecretMigrationOptions,
    ) -> MicrosandboxResult<SecretMigrationReport> {
        self.managed_secrets().migrate(options).await
    }

    /// Persistent catalog UUID identifying this local SQLite database.
    pub(crate) async fn catalog_uuid(&self) -> MicrosandboxResult<String> {
        let pools = self.db().await?;

        snapshot::catalog_uuid(pools.write()).await
    }
}
