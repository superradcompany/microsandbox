//! Local backend secret-store and catalog-identity accessors.

use microsandbox_utils::SECRETS_SUBDIR;

use super::{LocalContext, snapshot};
use crate::{
    MicrosandboxResult,
    secret_store::{
        LocalManagedSecrets, SecretMigrationOptions, SecretMigrationReport, SecretStore,
    },
};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl LocalContext {
    /// Configured host secret store scoped to `<home>/secrets/`.
    pub(crate) fn secret_store(&self) -> MicrosandboxResult<SecretStore> {
        SecretStore::from_env_with_secrets_dir(self.config().home().join(SECRETS_SUBDIR))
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
