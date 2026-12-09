//! Host-side network secret resolution at local sandbox launch and live rotation.

use microsandbox_network::{
    ResolvedNetworkConfig,
    config::{
        EnvNetworkSecretResolver, NetworkConfig, NetworkSecretResolveError, NetworkSecretResolver,
    },
};
use microsandbox_types::SecretSource;
use tokio::task;
use zeroize::Zeroizing;

use super::backend::SecretStore;
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Resolves local secret sources at sandbox launch or modification time.
#[derive(Debug, Clone)]
pub(crate) struct LocalSecretResolver {
    store: SecretStore,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl LocalSecretResolver {
    /// Creates a resolver backed by `store`.
    pub(crate) fn new(store: SecretStore) -> Self {
        Self { store }
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl NetworkSecretResolver for LocalSecretResolver {
    fn resolve(
        &self,
        source: &SecretSource,
    ) -> Result<Zeroizing<String>, NetworkSecretResolveError> {
        match source {
            SecretSource::Env { .. } => EnvNetworkSecretResolver.resolve(source),
            SecretSource::Store { reference } => self
                .store
                .resolve_reference(reference)
                .map_err(|message| NetworkSecretResolveError::ResolutionFailed { message }),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Resolve network secret sources without blocking async worker threads on secret-store I/O.
pub(crate) async fn resolve_network_config(
    network: NetworkConfig,
    store: SecretStore,
) -> MicrosandboxResult<ResolvedNetworkConfig> {
    let resolver = LocalSecretResolver::new(store);
    let resolved = if network.uses_store_secret_source() {
        task::spawn_blocking(move || network.resolve(&resolver))
            .await
            .map_err(|error| {
                MicrosandboxError::Runtime(format!("secret resolution task failed: {error}"))
            })?
    } else {
        network.resolve(&resolver)
    };

    resolved.map_err(|error| MicrosandboxError::InvalidConfig(error.to_string()))
}

/// Resolve one secret source, offloading secret-store lookups to a blocking thread.
pub(crate) async fn resolve_secret_source(
    source: &SecretSource,
    store: SecretStore,
) -> Result<Zeroizing<String>, NetworkSecretResolveError> {
    match source {
        SecretSource::Env { .. } => EnvNetworkSecretResolver.resolve(source),
        SecretSource::Store { reference } => {
            let reference = reference.clone();

            task::spawn_blocking(move || store.resolve_reference(&reference))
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
    use microsandbox_network::config::NetworkConfig;
    use microsandbox_types::SecretSource;
    use serde_json::json;

    use super::{LocalSecretResolver, resolve_network_config, resolve_secret_source};
    #[cfg(feature = "keyring")]
    use crate::HostSecretStore;
    use crate::secret_store::backend::{SecretNamespace, SecretStore};

    #[tokio::test(flavor = "current_thread")]
    async fn async_store_resolution_runs_on_current_thread_runtime_and_validates_references() {
        let dir = tempfile::tempdir().unwrap();
        let store = SecretStore::file(dir.path().join("secrets"));

        let invalid = SecretSource::store("bad\0reference");
        let error = resolve_secret_source(&invalid, store.clone())
            .await
            .unwrap_err();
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
        let error = resolve_network_config(config, store).await.unwrap_err();
        assert!(error.to_string().contains("null byte"));
    }

    #[test]
    fn file_backed_store_resolves_user_and_managed_references_separately() {
        let dir = tempfile::tempdir().unwrap();
        let store = SecretStore::file(dir.path().join("secrets"));
        let user_ref = "team/api-key";
        let managed_ref = "msb-managed/00000000-0000-4000-8000-000000000001/00000000-0000-4000-8000-000000000002/00000000-0000-4000-8000-000000000003";

        store
            .set(SecretNamespace::User, user_ref, b"user-secret-value")
            .unwrap();
        store
            .set(
                SecretNamespace::Managed,
                managed_ref,
                b"managed-secret-value",
            )
            .unwrap();

        let config: NetworkConfig = serde_json::from_value(json!({
            "secrets": {"secrets": [
                {
                    "env_var": "USER_KEY",
                    "placeholder": "$MSB_USER_KEY",
                    "source": {"kind": "store", "reference": user_ref},
                    "allowed_hosts": [{"exact": "example.com"}]
                },
                {
                    "env_var": "MANAGED_KEY",
                    "placeholder": "$MSB_MANAGED_KEY",
                    "source": {"kind": "store", "reference": managed_ref},
                    "allowed_hosts": [{"exact": "example.com"}]
                }
            ]}
        }))
        .unwrap();

        let resolved = config.resolve(&LocalSecretResolver::new(store)).unwrap();
        let launch = serde_json::to_value(&resolved).unwrap();
        assert_eq!(
            launch["config"]["secrets"]["secrets"][0]["value"],
            "user-secret-value"
        );
        assert_eq!(
            launch["config"]["secrets"]["secrets"][1]["value"],
            "managed-secret-value"
        );
    }

    #[test]
    #[cfg(feature = "keyring")]
    #[ignore = "writes disposable credentials to the current user's OS keyring"]
    fn stored_secrets_resolve_for_launch_and_rotation_without_changing_saved_config() {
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
        let store = SecretStore::from_env().unwrap();

        assert!(
            config
                .clone()
                .resolve(&LocalSecretResolver::new(store.clone()))
                .is_err()
        );
        for value in [
            "disposable-secret-before-rotation",
            "disposable-secret-after-rotation",
        ] {
            HostSecretStore::set(&reference, value).unwrap();
            let resolved = config
                .clone()
                .resolve(&LocalSecretResolver::new(store.clone()))
                .unwrap();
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
            .resolve(&LocalSecretResolver::new(store))
            .unwrap_err()
            .to_string();
        assert!(error.contains("was not found"));
        assert!(!error.contains("disposable-secret"));
    }
}
