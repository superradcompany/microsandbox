//! Local backend secret-store and catalog-identity accessors.

use microsandbox_utils::SECRETS_SUBDIR;

use super::{LocalContext, snapshot};
use crate::{
    MicrosandboxError, MicrosandboxResult,
    secret_store::{
        LocalManagedSecrets, SecretMigrationOptions, SecretMigrationReport, SecretStore,
        SecretStoreMode, SecretStoreStatus, backend::SecretNamespace,
    },
};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl LocalContext {
    /// Inspect the active secret store used by sandbox operations.
    ///
    /// Reads the current `MSB_SECRET_STORE` override.
    pub fn secret_store_status(&self) -> MicrosandboxResult<SecretStoreStatus> {
        self.config_sources().secret_store_status()
    }

    /// Inspect the host secret store used by [`Self::set_secret`] and [`Self::remove_secret`].
    ///
    /// The context captures this selection at construction.
    pub fn host_secret_store_status(&self) -> MicrosandboxResult<&SecretStoreStatus> {
        self.inner
            .host_secret_store_status
            .as_ref()
            .map_err(|message| MicrosandboxError::InvalidConfig(message.clone()))
    }

    /// Store or replace a user-owned secret in this context's host store.
    pub fn set_secret(&self, reference: &str, value: &str) -> MicrosandboxResult<()> {
        SecretStore::verify_user_entry(reference, value)?;

        self.host_secret_store()?
            .set(SecretNamespace::User, reference, value.as_bytes())
            .map_err(MicrosandboxError::Custom)
    }

    /// Remove a user-owned secret from this context's host store.
    ///
    /// Removing a missing reference succeeds.
    pub fn remove_secret(&self, reference: &str) -> MicrosandboxResult<()> {
        SecretStore::verify_user_reference(reference)?;

        self.host_secret_store()?
            .remove(SecretNamespace::User, reference)
            .map_err(MicrosandboxError::Custom)
    }

    /// Configured host secret store scoped to `<home>/secrets/`.
    pub(crate) fn secret_store(&self) -> MicrosandboxResult<SecretStore> {
        let status = self.secret_store_status()?;
        self.secret_store_for_mode(status.mode)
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

    fn host_secret_store(&self) -> MicrosandboxResult<SecretStore> {
        let status = self.host_secret_store_status()?;
        self.secret_store_for_mode(status.mode)
    }

    fn secret_store_for_mode(&self, mode: SecretStoreMode) -> MicrosandboxResult<SecretStore> {
        SecretStore::for_mode_with_secrets_dir(mode, self.config().home().join(SECRETS_SUBDIR))
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::env;

    use super::LocalContext;
    use crate::{
        MicrosandboxError,
        secret_store::{SecretStoreMode, SecretStoreSource, backend::SecretNamespace},
    };

    fn isolated_context(home: &std::path::Path) -> LocalContext {
        LocalContext::builder()
            .config_path(home.join("config.json"))
            .managed_config_path(home.join("managed.json"))
            .home(home)
            .secret_store(SecretStoreMode::File)
            .build()
            .unwrap()
    }

    #[test]
    fn context_scoped_secrets_are_isolated_and_validated() {
        let _env_guard = crate::test_support::lock_env();
        let previous = env::var_os("MSB_SECRET_STORE");
        // SAFETY: environment-dependent SDK tests hold the shared lock.
        unsafe { env::remove_var("MSB_SECRET_STORE") };
        let _restore = scopeguard::guard(previous, |previous| {
            // SAFETY: the shared environment lock remains held during restoration.
            unsafe {
                match previous {
                    Some(value) => env::set_var("MSB_SECRET_STORE", value),
                    None => env::remove_var("MSB_SECRET_STORE"),
                }
            }
        });

        let home_a = tempfile::tempdir().unwrap();
        let home_b = tempfile::tempdir().unwrap();
        let a = isolated_context(home_a.path());
        let b = isolated_context(home_b.path());

        a.set_secret("team/api-key", "value-a").unwrap();
        assert!(
            a.secret_store()
                .unwrap()
                .get(SecretNamespace::User, "team/api-key")
                .unwrap()
                .is_some()
        );
        assert!(
            b.secret_store()
                .unwrap()
                .get(SecretNamespace::User, "team/api-key")
                .unwrap()
                .is_none()
        );
        assert_eq!(
            a.secret_store_status().unwrap().file_dir.as_deref(),
            Some(home_a.path().join("secrets").as_path())
        );
        b.remove_secret("team/api-key").unwrap();

        a.set_secret("team/nul", "a\0b").unwrap();
        let stored_nul = a
            .secret_store()
            .unwrap()
            .get(SecretNamespace::User, "team/nul")
            .unwrap()
            .unwrap();
        assert_eq!(stored_nul.as_slice(), &b"a\0b"[..]);

        let fresh = tempfile::tempdir().unwrap();
        let invalid = isolated_context(fresh.path());
        for reference in ["", "bad\0reference", "msb-managed/cat/owner/entry"] {
            assert!(
                invalid.set_secret(reference, "value").is_err(),
                "{reference:?}"
            );
            assert!(invalid.remove_secret(reference).is_err(), "{reference:?}");
        }
        assert!(invalid.set_secret("team/api-key", "").is_err());
        assert!(!fresh.path().join("secrets").exists());
    }

    #[test]
    fn bound_secret_store_keeps_its_captured_backend_after_env_change() {
        let _env_guard = crate::test_support::lock_env();
        let previous = env::var_os("MSB_SECRET_STORE");
        // SAFETY: environment-dependent SDK tests hold the shared lock.
        unsafe { env::set_var("MSB_SECRET_STORE", "file") };
        let _restore = scopeguard::guard(previous, |previous| {
            // SAFETY: the shared environment lock remains held during restoration.
            unsafe {
                match previous {
                    Some(value) => env::set_var("MSB_SECRET_STORE", value),
                    None => env::remove_var("MSB_SECRET_STORE"),
                }
            }
        });

        let home = tempfile::tempdir().unwrap();
        let context = LocalContext::builder()
            .config_path(home.path().join("config.json"))
            .managed_config_path(home.path().join("managed.json"))
            .home(home.path())
            .build()
            .unwrap();

        context.set_secret("team/api-key", "value").unwrap();
        // An invalid override exercises live resolution without letting a
        // regression send the removal to the OS keyring.
        // SAFETY: environment-dependent SDK tests hold the shared lock.
        unsafe { env::set_var("MSB_SECRET_STORE", "invalid-test-mode") };

        let status = context.host_secret_store_status().unwrap();
        assert_eq!(status.mode, SecretStoreMode::File);
        assert_eq!(status.source, SecretStoreSource::Env);
        assert!(matches!(
            context.secret_store_status(),
            Err(MicrosandboxError::InvalidConfig(_))
        ));

        context.remove_secret("team/api-key").unwrap();
        assert!(
            context
                .host_secret_store()
                .unwrap()
                .get(SecretNamespace::User, "team/api-key")
                .unwrap()
                .is_none()
        );
    }
}
