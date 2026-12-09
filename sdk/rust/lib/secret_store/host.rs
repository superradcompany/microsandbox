//! Public host-side secret store API for user-owned references.

#[cfg(all(feature = "local", feature = "net"))]
use zeroize::Zeroizing;

use super::backend::{SecretNamespace, SecretStore, reject_managed_reference};
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Host-side secret store for user-owned secret references.
///
/// Uses the operating system credential store by default (`dev.microsandbox.secret`). Setting
/// `MSB_SECRET_STORE=file` opts into owner-private file storage under `$MSB_HOME/secrets/user/`.
pub struct HostSecretStore;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl HostSecretStore {
    /// Stores a secret value under an opaque user-owned reference.
    ///
    /// References starting with the reserved `msb-managed/` prefix are rejected.
    pub fn set(reference: &str, value: &str) -> MicrosandboxResult<()> {
        reject_managed_reference(reference)?;
        if value.is_empty() {
            return Err(MicrosandboxError::InvalidConfig(
                "secret store value must not be empty".to_string(),
            ));
        }

        let store = SecretStore::from_env()?;

        store
            .set(SecretNamespace::User, reference, value.as_bytes())
            .map_err(MicrosandboxError::Custom)
    }

    /// Removes a user-owned secret value. Removing a missing reference succeeds.
    ///
    /// References starting with the reserved `msb-managed/` prefix are rejected.
    pub fn remove(reference: &str) -> MicrosandboxResult<()> {
        reject_managed_reference(reference)?;

        let store = SecretStore::from_env()?;

        store
            .remove(SecretNamespace::User, reference)
            .map_err(MicrosandboxError::Custom)
    }

    /// Resolves a stored secret using the ambient environment configuration.
    #[cfg(all(feature = "local", feature = "net"))]
    #[allow(dead_code)]
    pub(crate) fn resolve(reference: &str) -> Result<Zeroizing<String>, String> {
        let store = SecretStore::from_env().map_err(|error| error.to_string())?;
        store.resolve_reference(reference)
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::HostSecretStore;

    #[test]
    fn rejects_invalid_and_reserved_references_before_store_access() {
        assert!(HostSecretStore::set("", "value").is_err());
        assert!(HostSecretStore::set("bad\0reference", "value").is_err());
        assert!(HostSecretStore::set("valid", "").is_err());
        assert!(HostSecretStore::remove("").is_err());

        let set_err = HostSecretStore::set("msb-managed/cat/owner/entry", "value")
            .unwrap_err()
            .to_string();
        assert!(set_err.contains("msb-managed/"));

        let remove_err = HostSecretStore::remove("msb-managed/cat/owner/entry")
            .unwrap_err()
            .to_string();
        assert!(remove_err.contains("msb-managed/"));
    }
}
