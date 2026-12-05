//! Host-side secret storage and source resolution.

#[cfg(all(feature = "local", feature = "net"))]
use microsandbox_network::{
    ResolvedNetworkConfig,
    config::{
        EnvNetworkSecretResolver, NetworkConfig, NetworkSecretResolveError, NetworkSecretResolver,
    },
};
#[cfg(all(feature = "local", feature = "net"))]
use microsandbox_types::SecretSource;
#[cfg(all(feature = "local", feature = "net"))]
use zeroize::Zeroizing;

use crate::config::keyring::KeyringStore;
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Service name for general microsandbox secrets in the OS keyring.
const SECRET_KEYRING_SERVICE: &str = "dev.microsandbox.secret";

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Host-side secret store backed by the operating system credential store.
pub struct HostSecretStore;

/// Resolves local secret sources at sandbox launch or modification time.
#[derive(Debug, Clone, Copy, Default)]
#[cfg(all(feature = "local", feature = "net"))]
pub(crate) struct LocalSecretResolver;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl HostSecretStore {
    /// Stores a secret value under an opaque reference.
    pub fn set(reference: &str, value: &str) -> MicrosandboxResult<()> {
        Self::validate_reference(reference)?;
        if value.is_empty() {
            return Err(MicrosandboxError::InvalidConfig(
                "secret store value must not be empty".to_string(),
            ));
        }
        KeyringStore::new(SECRET_KEYRING_SERVICE)
            .set(reference, value.as_bytes())
            .map_err(MicrosandboxError::Custom)
    }

    /// Removes a secret value. Removing a missing reference succeeds.
    pub fn remove(reference: &str) -> MicrosandboxResult<()> {
        Self::validate_reference(reference)?;
        KeyringStore::new(SECRET_KEYRING_SERVICE)
            .remove(reference)
            .map_err(MicrosandboxError::Custom)
    }

    /// Resolves a stored secret without exposing it through the public API.
    #[cfg(all(feature = "local", feature = "net"))]
    pub(crate) fn resolve(reference: &str) -> Result<Zeroizing<String>, String> {
        Self::validate_reference(reference).map_err(|error| error.to_string())?;
        let value = KeyringStore::new(SECRET_KEYRING_SERVICE)
            .get(reference)?
            .ok_or_else(|| format!("secret store reference `{reference}` was not found"))?;
        let value = std::str::from_utf8(value.as_slice()).map_err(|_| {
            format!("secret store reference `{reference}` does not contain valid UTF-8")
        })?;
        if value.is_empty() {
            return Err(format!("secret store reference `{reference}` is empty"));
        }
        Ok(Zeroizing::new(value.to_owned()))
    }

    fn validate_reference(reference: &str) -> MicrosandboxResult<()> {
        if reference.is_empty() {
            return Err(MicrosandboxError::InvalidConfig(
                "secret store reference must not be empty".to_string(),
            ));
        }
        if reference.contains('\0') {
            return Err(MicrosandboxError::InvalidConfig(
                "secret store reference must not contain a null byte".to_string(),
            ));
        }
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

#[cfg(all(feature = "local", feature = "net"))]
impl microsandbox_network::config::NetworkSecretResolver for LocalSecretResolver {
    fn resolve(
        &self,
        source: &SecretSource,
    ) -> Result<Zeroizing<String>, NetworkSecretResolveError> {
        match source {
            SecretSource::Env { .. } => EnvNetworkSecretResolver.resolve(source),
            SecretSource::Store { reference } => HostSecretStore::resolve(reference)
                .map_err(|message| NetworkSecretResolveError::ResolutionFailed { message }),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Resolve network secret sources without blocking async worker threads on OS keyring I/O.
#[cfg(all(feature = "local", feature = "net"))]
pub(crate) async fn resolve_network_config(
    network: NetworkConfig,
) -> MicrosandboxResult<ResolvedNetworkConfig> {
    let resolved = if network.uses_store_secret_source() {
        tokio::task::spawn_blocking(move || network.resolve(&LocalSecretResolver))
            .await
            .map_err(|error| {
                MicrosandboxError::Runtime(format!("secret resolution task failed: {error}"))
            })?
    } else {
        network.resolve(&LocalSecretResolver)
    };

    resolved.map_err(|error| MicrosandboxError::InvalidConfig(error.to_string()))
}

/// Resolve one secret source, offloading OS keyring lookups to a blocking thread.
#[cfg(all(feature = "local", feature = "net"))]
pub(crate) async fn resolve_secret_source(
    source: &SecretSource,
) -> Result<Zeroizing<String>, NetworkSecretResolveError> {
    match source {
        SecretSource::Env { .. } => EnvNetworkSecretResolver.resolve(source),
        SecretSource::Store { reference } => {
            let reference = reference.clone();
            tokio::task::spawn_blocking(move || HostSecretStore::resolve(&reference))
                .await
                .map_err(|error| NetworkSecretResolveError::ResolutionFailed {
                    message: format!("secret resolution task failed: {error}"),
                })?
                .map_err(|message| NetworkSecretResolveError::ResolutionFailed { message })
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::HostSecretStore;

    #[test]
    fn rejects_invalid_references_and_empty_values_before_keyring_access() {
        assert!(HostSecretStore::set("", "value").is_err());
        assert!(HostSecretStore::set("bad\0reference", "value").is_err());
        assert!(HostSecretStore::set("valid", "").is_err());
        assert!(HostSecretStore::remove("").is_err());
    }

    #[tokio::test(flavor = "current_thread")]
    #[cfg(all(feature = "local", feature = "net"))]
    async fn async_store_resolution_runs_on_current_thread_runtime_and_validates_references() {
        use microsandbox_network::config::NetworkConfig;
        use microsandbox_types::SecretSource;
        use serde_json::json;

        use super::{resolve_network_config, resolve_secret_source};

        let invalid = SecretSource::store("bad\0reference");
        let error = resolve_secret_source(&invalid).await.unwrap_err();
        assert!(error.to_string().contains("null byte"));

        let config: NetworkConfig = serde_json::from_value(json!({
            "secrets": {"secrets": [{
                "env_var": "API_KEY",
                "placeholder": "$MSB_API_KEY",
                "source": {"kind": "store", "reference": "bad\0reference"},
                "allowed_hosts": [{"exact": "example.com"}]
            }]}
        }))
        .unwrap();
        assert!(config.uses_store_secret_source());
        let error = resolve_network_config(config).await.unwrap_err();
        assert!(error.to_string().contains("null byte"));
    }

    #[test]
    #[cfg(all(feature = "keyring", feature = "local", feature = "net"))]
    #[ignore = "writes disposable credentials to the current user's OS keyring"]
    fn stored_secrets_resolve_for_launch_and_rotation_without_changing_saved_config() {
        use microsandbox_network::config::NetworkConfig;
        use serde_json::json;

        use super::LocalSecretResolver;

        let dir = tempfile::tempdir().unwrap();
        let reference = format!("test/{}", dir.path().file_name().unwrap().to_string_lossy());
        let _cleanup = scopeguard::guard((), |_| {
            let _ = HostSecretStore::remove(&reference);
        });
        let config: NetworkConfig = serde_json::from_value(json!({
            "secrets": {"secrets": [{
                "env_var": "API_KEY",
                "placeholder": "$MSB_API_KEY",
                "source": {"kind": "store", "reference": reference},
                "allowed_hosts": [{"exact": "example.com"}]
            }]},
            "outbound_proxy": {
                "protocol": "socks5",
                "address": "127.0.0.1:1080",
                "credentials": {
                    "username": "test",
                    "password": {"kind": "store", "reference": reference}
                }
            }
        }))
        .unwrap();
        let saved = serde_json::to_value(&config).unwrap();

        assert!(config.clone().resolve(&LocalSecretResolver).is_err());
        for value in [
            "disposable-secret-before-rotation",
            "disposable-secret-after-rotation",
        ] {
            HostSecretStore::set(&reference, value).unwrap();
            let resolved = config.clone().resolve(&LocalSecretResolver).unwrap();
            let launch = serde_json::to_value(&resolved).unwrap();
            assert_eq!(launch["config"]["secrets"]["secrets"][0]["value"], value);
            assert!(launch["outbound_proxy"].to_string().contains(value));
            assert!(!format!("{resolved:?}").contains(value));
            assert!(!saved.to_string().contains(value));
            assert_eq!(serde_json::to_value(&config).unwrap(), saved);
        }

        HostSecretStore::remove(&reference).unwrap();
        HostSecretStore::remove(&reference).unwrap();
        let error = config
            .resolve(&LocalSecretResolver)
            .unwrap_err()
            .to_string();
        assert!(error.contains("was not found"));
        assert!(!error.contains("disposable-secret"));
    }
}
