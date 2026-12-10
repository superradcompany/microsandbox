//! Secret-store backend selection, namespaces, and reference validation.

use std::{
    env::{self, VarError},
    fmt,
    path::{self, PathBuf},
    str::{self, FromStr},
};

use microsandbox_utils::{SECRETS_SUBDIR, resolve_home};
use serde::{Deserialize, Serialize};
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretStoreMode {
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

/// Configured secret-store handle bound to either the OS keyring or an anchored file directory.
#[derive(Debug, Clone)]
pub(crate) struct SecretStore {
    backend: SecretStoreBackend,
}

#[derive(Debug, Clone)]
enum SecretStoreBackend {
    Keyring,
    File(FileSecretStore),
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SecretStoreMode {
    /// Parse the selected mode from `MSB_SECRET_STORE`, defaulting to OS keyring.
    pub fn from_env() -> MicrosandboxResult<Self> {
        match env::var(SECRET_STORE_ENV_VAR) {
            Ok(value) => value.parse(),
            Err(VarError::NotPresent) => Ok(Self::Keyring),
            Err(VarError::NotUnicode(_)) => Err(MicrosandboxError::InvalidConfig(format!(
                "{SECRET_STORE_ENV_VAR} must be valid UTF-8 (`keyring` or `file`)"
            ))),
        }
    }

    /// Return the alternate host secret-store backend.
    #[cfg(feature = "local")]
    pub(crate) const fn other(self) -> Self {
        match self {
            Self::Keyring => Self::File,
            Self::File => Self::Keyring,
        }
    }

    /// Human-readable backend name for diagnostic error messages.
    #[cfg(feature = "local")]
    pub(crate) const fn display_name(self) -> &'static str {
        match self {
            Self::Keyring => "OS keyring",
            Self::File => "file secret store",
        }
    }

    /// Actionable hint explaining how to select this backend.
    #[cfg(feature = "local")]
    pub(crate) const fn switch_hint(self) -> &'static str {
        match self {
            Self::Keyring => {
                "unset MSB_SECRET_STORE or set MSB_SECRET_STORE=keyring to use the OS keyring"
            }
            Self::File => "set MSB_SECRET_STORE=file to use the file store",
        }
    }
}

impl SecretNamespace {
    /// Select the owning namespace for a `SecretSource::Store` reference.
    #[cfg(feature = "local")]
    pub(crate) fn for_reference(reference: &str) -> Self {
        if SecretStore::is_managed_reference(reference) {
            Self::Managed
        } else {
            Self::User
        }
    }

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
        let backend = match SecretStoreMode::from_env()? {
            SecretStoreMode::Keyring => SecretStoreBackend::Keyring,
            SecretStoreMode::File => {
                let dir = anchor_secrets_dir(resolve_home().join(SECRETS_SUBDIR))?;
                SecretStoreBackend::File(FileSecretStore::new(dir))
            }
        };

        Ok(Self { backend })
    }

    /// Construct a store using `MSB_SECRET_STORE` and an explicit `secrets/` directory.
    #[cfg(feature = "local")]
    pub(crate) fn from_env_with_secrets_dir(secrets_dir: PathBuf) -> MicrosandboxResult<Self> {
        Self::for_mode_with_secrets_dir(SecretStoreMode::from_env()?, secrets_dir)
    }

    /// Construct a store for an explicit backend `mode` and `secrets/` directory.
    #[cfg(feature = "local")]
    pub(crate) fn for_mode_with_secrets_dir(
        mode: SecretStoreMode,
        secrets_dir: PathBuf,
    ) -> MicrosandboxResult<Self> {
        let backend = match mode {
            SecretStoreMode::Keyring => SecretStoreBackend::Keyring,
            SecretStoreMode::File => {
                let dir = anchor_secrets_dir(secrets_dir)?;
                SecretStoreBackend::File(FileSecretStore::new(dir))
            }
        };

        Ok(Self { backend })
    }

    /// Construct a file-backed store rooted at `secrets_dir`.
    #[cfg(all(test, feature = "local"))]
    pub(crate) fn file(secrets_dir: PathBuf) -> Self {
        let dir = anchor_secrets_dir(secrets_dir).expect("anchor test secrets_dir");
        Self {
            backend: SecretStoreBackend::File(FileSecretStore::new(dir)),
        }
    }

    /// Active backend mode (`keyring` or `file`).
    #[cfg(feature = "local")]
    pub(crate) fn mode(&self) -> SecretStoreMode {
        match &self.backend {
            SecretStoreBackend::Keyring => SecretStoreMode::Keyring,
            SecretStoreBackend::File(_) => SecretStoreMode::File,
        }
    }

    /// Returns true when `reference` belongs to the SDK-managed secret namespace.
    pub(crate) fn is_managed_reference(reference: &str) -> bool {
        reference.starts_with(MANAGED_REFERENCE_PREFIX)
    }

    /// Verify basic secret-store reference invariants.
    pub(crate) fn verify_reference(reference: &str) -> MicrosandboxResult<()> {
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

    /// Verify a caller-supplied reference and refuse the reserved `msb-managed/` namespace.
    pub(crate) fn verify_user_reference(reference: &str) -> MicrosandboxResult<()> {
        Self::verify_reference(reference)?;
        if Self::is_managed_reference(reference) {
            return Err(MicrosandboxError::InvalidConfig(format!(
                "secret store reference `{reference}` cannot use the reserved `{MANAGED_REFERENCE_PREFIX}` prefix"
            )));
        }

        Ok(())
    }

    /// Store `value` under `reference` in `namespace`.
    pub(crate) fn set(
        &self,
        namespace: SecretNamespace,
        reference: &str,
        value: &[u8],
    ) -> Result<(), String> {
        match &self.backend {
            SecretStoreBackend::Keyring => KeyringStore::new(namespace.keyring_service())
                .set(reference, value)
                .map_err(with_headless_hint),
            SecretStoreBackend::File(file_store) => file_store.set(namespace, reference, value),
        }
    }

    /// Read the bytes stored under `reference` in `namespace`, if present.
    #[cfg(feature = "local")]
    pub(crate) fn get(
        &self,
        namespace: SecretNamespace,
        reference: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        match &self.backend {
            SecretStoreBackend::Keyring => KeyringStore::new(namespace.keyring_service())
                .get(reference)
                .map_err(with_headless_hint),
            SecretStoreBackend::File(file_store) => file_store.get(namespace, reference),
        }
    }

    /// Remove `reference` from `namespace`. Removing a missing entry succeeds.
    pub(crate) fn remove(&self, namespace: SecretNamespace, reference: &str) -> Result<(), String> {
        match &self.backend {
            SecretStoreBackend::Keyring => KeyringStore::new(namespace.keyring_service())
                .remove(reference)
                .map_err(with_headless_hint),
            SecretStoreBackend::File(file_store) => file_store.remove(namespace, reference),
        }
    }

    /// Return true when `reference` exists in this backend without creating files or mutating
    /// store state. Used for fail-closed mismatch diagnostics against an alternate backend.
    #[cfg(feature = "local")]
    pub(crate) fn contains(&self, namespace: SecretNamespace, reference: &str) -> bool {
        match &self.backend {
            SecretStoreBackend::Keyring => matches!(
                KeyringStore::new(namespace.keyring_service()).get(reference),
                Ok(Some(_))
            ),
            SecretStoreBackend::File(file_store) => file_store.contains(namespace, reference),
        }
    }

    /// Resolve a `SecretSource::Store` reference from its owning namespace.
    #[cfg(feature = "local")]
    pub(crate) fn resolve_reference(&self, reference: &str) -> Result<Zeroizing<String>, String> {
        self.resolve_reference_with_hint(reference, None)
    }

    /// Resolve a `SecretSource::Store` reference, checking `alternate` only on a miss to produce
    /// an actionable fail-closed mismatch hint.
    #[cfg(feature = "local")]
    pub(crate) fn resolve_reference_with_hint(
        &self,
        reference: &str,
        alternate: Option<&Self>,
    ) -> Result<Zeroizing<String>, String> {
        Self::verify_reference(reference).map_err(|error| error.to_string())?;

        let namespace = SecretNamespace::for_reference(reference);
        let raw_value = self
            .get(namespace, reference)?
            .ok_or_else(|| self.missing_reference_error(namespace, reference, alternate))?;
        let value = str::from_utf8(raw_value.as_slice()).map_err(|_| {
            format!("secret store reference `{reference}` does not contain valid UTF-8")
        })?;
        if value.is_empty() {
            return Err(format!("secret store reference `{reference}` is empty"));
        }

        Ok(Zeroizing::new(value.to_owned()))
    }

    /// Build a fail-closed error when `reference` is missing from the active store, hinting if an
    /// entry with the same reference exists in `alternate`.
    #[cfg(feature = "local")]
    fn missing_reference_error(
        &self,
        namespace: SecretNamespace,
        reference: &str,
        alternate: Option<&Self>,
    ) -> String {
        if let Some(alt) = alternate
            && alt.contains(namespace, reference)
        {
            return format!(
                "secret store reference `{reference}` was not found in the {}, \
                 but an entry exists in the {}; {}",
                self.mode().display_name(),
                alt.mode().display_name(),
                alt.mode().switch_hint(),
            );
        }

        format!("secret store reference `{reference}` was not found")
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl fmt::Display for SecretStoreMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Keyring => "keyring",
            Self::File => "file",
        };
        f.write_str(label)
    }
}

impl FromStr for SecretStoreMode {
    type Err = MicrosandboxError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "" | "keyring" => Ok(Self::Keyring),
            "file" => Ok(Self::File),
            other => Err(MicrosandboxError::InvalidConfig(format!(
                "invalid {SECRET_STORE_ENV_VAR} value `{other}`; expected `keyring` or `file`"
            ))),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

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
        "{error} (if no OS credential store is available in this environment, \
         set {SECRET_STORE_ENV_VAR}=file to opt into owner-private file storage \
         under $MSB_HOME/secrets/)"
    )
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::{SecretStore, SecretStoreMode};

    #[test]
    fn parses_secret_store_mode_and_fails_closed_on_unknown_values() {
        assert_eq!(
            "".parse::<SecretStoreMode>().unwrap(),
            SecretStoreMode::Keyring
        );
        assert_eq!(
            "keyring".parse::<SecretStoreMode>().unwrap(),
            SecretStoreMode::Keyring
        );
        assert_eq!(
            "file".parse::<SecretStoreMode>().unwrap(),
            SecretStoreMode::File
        );

        let error = "plaintext"
            .parse::<SecretStoreMode>()
            .unwrap_err()
            .to_string();
        assert!(error.contains("MSB_SECRET_STORE"));
        assert!(error.contains("plaintext"));
        assert!("FILE".parse::<SecretStoreMode>().is_err());
    }

    #[test]
    fn rejects_reserved_managed_prefix_for_caller_references() {
        assert!(SecretStore::is_managed_reference("msb-managed/a/b/c"));
        assert!(!SecretStore::is_managed_reference("msb-managed"));
        assert!(!SecretStore::is_managed_reference("team/api-key"));

        assert!(SecretStore::verify_user_reference("team/api-key").is_ok());

        let error = SecretStore::verify_user_reference("msb-managed/catalog/owner/entry")
            .unwrap_err()
            .to_string();
        assert!(error.contains("reserved"));
        assert!(error.contains("msb-managed/"));
    }

    #[cfg(feature = "local")]
    #[test]
    fn missing_reference_error_hints_when_entry_exists_in_file_store() {
        use super::SecretNamespace;

        let dir = tempfile::tempdir().unwrap();
        let secrets_dir = dir.path().join("secrets");
        let reference = "msb-managed/cat/owner/entry";
        let secret_value = "never-leaked-in-error-hint";

        let keyring_store =
            SecretStore::for_mode_with_secrets_dir(SecretStoreMode::Keyring, secrets_dir.clone())
                .unwrap();
        let file_store = SecretStore::file(secrets_dir.clone());

        // Missing from both stores yields the plain error and never creates secrets_dir.
        let plain = keyring_store.missing_reference_error(
            SecretNamespace::Managed,
            reference,
            Some(&file_store),
        );
        assert_eq!(
            plain,
            format!("secret store reference `{reference}` was not found")
        );
        assert!(!secrets_dir.exists());

        // Present in file store yields the actionable mismatch hint without leaking the value.
        file_store
            .set(SecretNamespace::Managed, reference, secret_value.as_bytes())
            .unwrap();

        let hinted = keyring_store.missing_reference_error(
            SecretNamespace::Managed,
            reference,
            Some(&file_store),
        );
        assert!(hinted.contains("OS keyring"));
        assert!(hinted.contains("file secret store"));
        assert!(hinted.contains("MSB_SECRET_STORE=file"));
        assert!(!hinted.contains(secret_value));
    }
}
