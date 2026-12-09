//! Secret-store backend selection, namespaces, and reference validation.

use std::{
    env::{self, VarError},
    path::{self, PathBuf},
    str,
};

use microsandbox_utils::{SECRETS_SUBDIR, resolve_home};
#[cfg(feature = "local")]
use zeroize::Zeroizing;

use super::{file::FileSecretStore, keyring::KeyringStore};
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Environment variable selecting the host secret-store backend (`keyring` or `file`).
pub(crate) const SECRET_STORE_ENV_VAR: &str = "MSB_SECRET_STORE";

/// OS keyring service name for user-owned secrets (`HostSecretStore` / `msb secret`).
pub(crate) const USER_KEYRING_SERVICE: &str = "dev.microsandbox.secret";

/// OS keyring service name for SDK-managed auto-stored sandbox secrets.
#[cfg(any(test, feature = "local"))]
pub(crate) const MANAGED_KEYRING_SERVICE: &str = "dev.microsandbox.managed-secret";

/// Reserved reference prefix for SDK-managed sandbox secrets.
pub(crate) const MANAGED_REFERENCE_PREFIX: &str = "msb-managed/";

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Host secret-store backend selected for the process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SecretStoreMode {
    /// OS credential store (macOS Keychain, Linux Secret Service, Windows Credential Manager).
    Keyring,

    /// Opt-in owner-private file store under `$MSB_HOME/secrets/{user,managed}/`.
    File,
}

/// Logical secret namespace separating user-owned and SDK-managed entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SecretNamespace {
    /// Explicitly managed by the user via `HostSecretStore` or `msb secret`.
    User,

    /// Automatically managed by the SDK for local sandbox literal secrets.
    #[cfg(any(test, feature = "local"))]
    Managed,
}

/// Configured secret-store handle bound to a mode and optional file-store root.
#[derive(Debug, Clone)]
pub(crate) struct SecretStore {
    mode: SecretStoreMode,
    secrets_dir: Option<PathBuf>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SecretStoreMode {
    /// Parse the selected mode from `MSB_SECRET_STORE`, defaulting to OS keyring.
    pub(crate) fn from_env() -> MicrosandboxResult<Self> {
        match env::var(SECRET_STORE_ENV_VAR) {
            Ok(value) => Self::parse(Some(value.as_str())),
            Err(VarError::NotPresent) => Ok(Self::Keyring),
            Err(VarError::NotUnicode(_)) => Err(MicrosandboxError::InvalidConfig(format!(
                "{SECRET_STORE_ENV_VAR} must be valid UTF-8 (`keyring` or `file`)"
            ))),
        }
    }

    /// Parse an optional mode string; empty or unset defaults to `Keyring`, unknown values fail closed.
    pub(crate) fn parse(value: Option<&str>) -> MicrosandboxResult<Self> {
        match value {
            None | Some("") | Some("keyring") => Ok(Self::Keyring),
            Some("file") => Ok(Self::File),
            Some(other) => Err(MicrosandboxError::InvalidConfig(format!(
                "invalid {SECRET_STORE_ENV_VAR} value `{other}`; expected `keyring` or `file`"
            ))),
        }
    }
}

impl SecretNamespace {
    /// OS keyring service name for this namespace.
    pub(crate) const fn keyring_service(self) -> &'static str {
        match self {
            Self::User => USER_KEYRING_SERVICE,
            #[cfg(any(test, feature = "local"))]
            Self::Managed => MANAGED_KEYRING_SERVICE,
        }
    }

    /// Directory name under `$MSB_HOME/secrets/` for file-backed storage.
    pub(crate) const fn subdir(self) -> &'static str {
        match self {
            Self::User => "user",
            #[cfg(any(test, feature = "local"))]
            Self::Managed => "managed",
        }
    }
}

impl SecretStore {
    /// Construct a store using `MSB_SECRET_STORE` and the default home's `secrets/` directory.
    ///
    /// Does not read `config.json` or touch the filesystem unless `MSB_SECRET_STORE=file`.
    pub(crate) fn from_env() -> MicrosandboxResult<Self> {
        let mode = SecretStoreMode::from_env()?;
        let secrets_dir = match mode {
            SecretStoreMode::Keyring => None,
            SecretStoreMode::File => Some(anchor_secrets_dir(resolve_home().join(SECRETS_SUBDIR))?),
        };

        Ok(Self { mode, secrets_dir })
    }

    /// Construct a store using `MSB_SECRET_STORE` and an explicit `secrets/` directory.
    #[cfg(feature = "local")]
    pub(crate) fn from_env_with_secrets_dir(secrets_dir: PathBuf) -> MicrosandboxResult<Self> {
        let mode = SecretStoreMode::from_env()?;
        let secrets_dir = match mode {
            SecretStoreMode::Keyring => None,
            SecretStoreMode::File => Some(anchor_secrets_dir(secrets_dir)?),
        };

        Ok(Self { mode, secrets_dir })
    }

    /// Construct a file-backed store rooted at `secrets_dir`.
    #[cfg(all(test, feature = "local"))]
    pub(crate) fn file(secrets_dir: PathBuf) -> Self {
        Self {
            mode: SecretStoreMode::File,
            secrets_dir: Some(anchor_secrets_dir(secrets_dir).expect("anchor test secrets_dir")),
        }
    }

    /// Store `value` under `reference` in `namespace`.
    pub(crate) fn set(
        &self,
        namespace: SecretNamespace,
        reference: &str,
        value: &[u8],
    ) -> Result<(), String> {
        match self.mode {
            SecretStoreMode::Keyring => KeyringStore::new(namespace.keyring_service())
                .set(reference, value)
                .map_err(with_headless_hint),
            SecretStoreMode::File => {
                let dir = self.secrets_dir.as_deref().ok_or_else(|| {
                    "file secret store is missing its secrets directory".to_owned()
                })?;
                FileSecretStore::set(dir, namespace, reference, value)
            }
        }
    }

    /// Read the bytes stored under `reference` in `namespace`, if present.
    #[cfg(feature = "local")]
    pub(crate) fn get(
        &self,
        namespace: SecretNamespace,
        reference: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        match self.mode {
            SecretStoreMode::Keyring => KeyringStore::new(namespace.keyring_service())
                .get(reference)
                .map_err(with_headless_hint),
            SecretStoreMode::File => {
                let dir = self.secrets_dir.as_deref().ok_or_else(|| {
                    "file secret store is missing its secrets directory".to_owned()
                })?;
                FileSecretStore::get(dir, namespace, reference)
            }
        }
    }

    /// Remove `reference` from `namespace`. Removing a missing entry succeeds.
    pub(crate) fn remove(&self, namespace: SecretNamespace, reference: &str) -> Result<(), String> {
        match self.mode {
            SecretStoreMode::Keyring => KeyringStore::new(namespace.keyring_service())
                .remove(reference)
                .map_err(with_headless_hint),
            SecretStoreMode::File => {
                let dir = self.secrets_dir.as_deref().ok_or_else(|| {
                    "file secret store is missing its secrets directory".to_owned()
                })?;
                FileSecretStore::remove(dir, namespace, reference)
            }
        }
    }

    /// Resolve a `SecretSource::Store` reference from its owning namespace.
    #[cfg(feature = "local")]
    pub(crate) fn resolve_reference(&self, reference: &str) -> Result<Zeroizing<String>, String> {
        validate_reference(reference).map_err(|error| error.to_string())?;

        let namespace = if is_managed_reference(reference) {
            SecretNamespace::Managed
        } else {
            SecretNamespace::User
        };

        let raw_value = self
            .get(namespace, reference)?
            .ok_or_else(|| format!("secret store reference `{reference}` was not found"))?;
        let value = str::from_utf8(raw_value.as_slice()).map_err(|_| {
            format!("secret store reference `{reference}` does not contain valid UTF-8")
        })?;
        if value.is_empty() {
            return Err(format!("secret store reference `{reference}` is empty"));
        }

        Ok(Zeroizing::new(value.to_owned()))
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Returns true when `reference` belongs to the SDK-managed secret namespace.
pub(crate) fn is_managed_reference(reference: &str) -> bool {
    reference.starts_with(MANAGED_REFERENCE_PREFIX)
}

/// Validate basic secret-store reference invariants.
pub(crate) fn validate_reference(reference: &str) -> MicrosandboxResult<()> {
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

/// Validate a caller-supplied reference and reject the reserved `msb-managed/` namespace.
pub(crate) fn reject_managed_reference(reference: &str) -> MicrosandboxResult<()> {
    validate_reference(reference)?;
    if is_managed_reference(reference) {
        return Err(MicrosandboxError::InvalidConfig(format!(
            "secret store reference `{reference}` cannot use the reserved `{MANAGED_REFERENCE_PREFIX}` prefix"
        )));
    }
    Ok(())
}

fn anchor_secrets_dir(dir: PathBuf) -> MicrosandboxResult<PathBuf> {
    path::absolute(&dir).map_err(|error| {
        MicrosandboxError::InvalidConfig(format!(
            "failed to resolve secret store directory `{}`: {error}",
            dir.display()
        ))
    })
}

fn with_headless_hint(error: String) -> String {
    format!(
        "{error} (if no OS credential store is available in this environment, set {SECRET_STORE_ENV_VAR}=file to opt into owner-private file storage under $MSB_HOME/secrets/)"
    )
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::{SecretStoreMode, is_managed_reference, reject_managed_reference};

    #[test]
    fn parses_secret_store_mode_and_fails_closed_on_unknown_values() {
        assert_eq!(
            SecretStoreMode::parse(None).unwrap(),
            SecretStoreMode::Keyring
        );
        assert_eq!(
            SecretStoreMode::parse(Some("")).unwrap(),
            SecretStoreMode::Keyring
        );
        assert_eq!(
            SecretStoreMode::parse(Some("keyring")).unwrap(),
            SecretStoreMode::Keyring
        );
        assert_eq!(
            SecretStoreMode::parse(Some("file")).unwrap(),
            SecretStoreMode::File
        );

        let error = SecretStoreMode::parse(Some("plaintext"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("MSB_SECRET_STORE"));
        assert!(error.contains("plaintext"));
        assert!(SecretStoreMode::parse(Some("FILE")).is_err());
    }

    #[test]
    fn rejects_reserved_managed_prefix_for_caller_references() {
        assert!(is_managed_reference("msb-managed/a/b/c"));
        assert!(!is_managed_reference("msb-managed"));
        assert!(!is_managed_reference("team/api-key"));

        assert!(reject_managed_reference("team/api-key").is_ok());
        let error = reject_managed_reference("msb-managed/catalog/owner/entry")
            .unwrap_err()
            .to_string();
        assert!(error.contains("reserved"));
        assert!(error.contains("msb-managed/"));
    }
}
