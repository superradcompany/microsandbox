//! Local backend secret-store and catalog-identity accessors.

use microsandbox_utils::SECRETS_SUBDIR;

use super::{LocalContext, snapshot};
use crate::{
    MicrosandboxResult,
    secret_store::{LocalManagedSecrets, SecretStore},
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

    /// Persistent catalog UUID identifying this local SQLite database.
    pub(crate) async fn catalog_uuid(&self) -> MicrosandboxResult<String> {
        let pools = self.db().await?;

        snapshot::catalog_uuid(pools.write()).await
    }
}
