//! Secret-store backend selection, namespaces, and reference validation.

use std::{
    env::{self, VarError},
    fmt,
    path::{self, Path, PathBuf},
    str::{self, FromStr},
    sync::Mutex,
};

use microsandbox_utils::{SECRETS_SUBDIR, resolve_home};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{file::FileSecretStore, keyring::KeyringStore};
use crate::{
    MicrosandboxError, MicrosandboxResult,
    config::{
        GlobalConfigPatch, config_path, persistence::ManagedConfig,
        runtime_paths::resolve_home_path,
    },
};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Serializes check-then-set keyring transfers against ordinary in-process keyring mutations when
/// the OS keyring lacks an atomic create-if-absent primitive.
static KEYRING_TRANSFER_LOCK: Mutex<()> = Mutex::new(());

/// Environment variable selecting the host secret-store backend (`keyring` or `file`).
pub(crate) const SECRET_STORE_ENV_VAR: &str = "MSB_SECRET_STORE";

/// Environment variable selecting the Microsandbox home directory.
const MSB_HOME_ENV_VAR: &str = "MSB_HOME";

/// OS keyring service name for user-owned secrets (`HostSecretStore` / `msb secret`).
pub(crate) const USER_KEYRING_SERVICE: &str = "dev.microsandbox.secret";

/// OS keyring service name for SDK-managed auto-stored sandbox secrets.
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

/// Configuration layer that selected the active host secret-store backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretStoreSource {
    /// Built-in default (`keyring`).
    Default,

    /// User configuration file (`config.json`, honoring `MSB_CONFIG_PATH`).
    UserConfig,

    /// Process environment variable (`MSB_SECRET_STORE`).
    Env,

    /// System-wide managed policy (`managed.json`).
    ManagedConfig,
}

/// Resolved host secret-store configuration and its provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretStoreStatus {
    /// Active backend (`keyring` or `file`).
    pub mode: SecretStoreMode,

    /// Configuration layer that selected `mode`.
    pub source: SecretStoreSource,

    /// Config file path when `source` is `UserConfig` or `ManagedConfig`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_path: Option<PathBuf>,

    /// Directory used for file-backed storage when `mode` is `file`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_dir: Option<PathBuf>,
}

/// Inputs used to resolve a [`SecretStoreStatus`] across configuration layers.
pub(crate) struct SecretStoreLayers {
    pub(crate) managed_store: Option<Option<SecretStoreMode>>,
    pub(crate) managed_file: Option<PathBuf>,
    pub(crate) env_mode: Option<SecretStoreMode>,
    pub(crate) defaults_store: Option<Option<SecretStoreMode>>,
    pub(crate) defaults_file: Option<PathBuf>,
    pub(crate) secrets_dir: PathBuf,
}

/// Logical secret namespace separating user-owned and SDK-managed entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SecretNamespace {
    /// Explicitly managed by the user via `HostSecretStore` or `msb secret`.
    User,

    /// Automatically managed by the SDK for local sandbox literal secrets.
    Managed,
}

/// Configured secret-store handle bound to a mode and anchored local file-store handle.
///
/// In `Keyring` mode, `file_store` is never written to or created; it is retained only so a
/// lookup miss can check the same configured home's file store and emit a mismatch hint.
#[derive(Debug, Clone)]
pub(crate) struct SecretStore {
    mode: SecretStoreMode,
    file_store: Option<FileSecretStore>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SecretStoreMode {
    /// Parse the selected mode from `MSB_SECRET_STORE`, defaulting to OS keyring.
    pub fn from_env() -> MicrosandboxResult<Self> {
        Ok(Self::from_env_opt()?.unwrap_or(Self::Keyring))
    }

    /// Parse an explicit non-empty `MSB_SECRET_STORE` override.
    ///
    /// Missing or empty values return `Ok(None)` so lower configuration layers (such as
    /// `config.json`) can supply the default. Invalid UTF-8 or unknown values fail closed.
    pub(crate) fn from_env_opt() -> MicrosandboxResult<Option<Self>> {
        match env::var(SECRET_STORE_ENV_VAR) {
            Ok(value) if value.is_empty() => Ok(None),
            Ok(value) => value.parse().map(Some),
            Err(VarError::NotPresent) => Ok(None),
            Err(VarError::NotUnicode(_)) => Err(MicrosandboxError::InvalidConfig(format!(
                "{SECRET_STORE_ENV_VAR} must be valid UTF-8 (`keyring` or `file`)"
            ))),
        }
    }

    /// Return the alternate host secret-store backend.
    pub(crate) const fn other(self) -> Self {
        match self {
            Self::Keyring => Self::File,
            Self::File => Self::Keyring,
        }
    }

    /// Human-readable backend name for diagnostic error messages.
    pub(crate) const fn display_name(self) -> &'static str {
        match self {
            Self::Keyring => "OS keyring",
            Self::File => "file secret store",
        }
    }
}

impl SecretStoreStatus {
    /// Whether `managed.json` enforces this store selection.
    pub const fn is_managed(&self) -> bool {
        matches!(self.source, SecretStoreSource::ManagedConfig)
    }

    /// Resolve the effective host secret-store selection from explicit configuration layers.
    ///
    /// Precedence from highest to lowest:
    /// 1. `managed.json` (`overrides.secrets.store`, including an explicit `null` clear)
    /// 2. `MSB_SECRET_STORE` (non-empty)
    /// 3. Configured defaults (`config.json` `secrets.store` / backend builder)
    /// 4. Built-in default (`keyring`)
    ///
    /// `MSB_SECRET_STORE` is always validated when present so invalid values fail closed.
    pub(crate) fn resolve(layers: SecretStoreLayers) -> Self {
        if let Some(override_mode) = layers.managed_store {
            return Self::new(
                override_mode.unwrap_or(SecretStoreMode::Keyring),
                SecretStoreSource::ManagedConfig,
                layers.managed_file,
                layers.secrets_dir,
            );
        }

        if let Some(mode) = layers.env_mode {
            return Self::new(mode, SecretStoreSource::Env, None, layers.secrets_dir);
        }

        if let Some(Some(mode)) = layers.defaults_store {
            return Self::new(
                mode,
                SecretStoreSource::UserConfig,
                layers.defaults_file,
                layers.secrets_dir,
            );
        }

        Self::new(
            SecretStoreMode::Keyring,
            SecretStoreSource::Default,
            None,
            layers.secrets_dir,
        )
    }

    /// Resolve the ambient host secret-store selection without constructing a full backend.
    ///
    /// Always validates `managed.json` and `MSB_SECRET_STORE` first. When neither layer selects
    /// the store, reads `config.json` (failing closed if it cannot be parsed).
    pub(crate) fn resolve_ambient(
        user_config_path: Option<&Path>,
        managed_config_path: Option<&Path>,
    ) -> MicrosandboxResult<(Self, PathBuf)> {
        let managed = ManagedConfig::load(managed_config_path)?;
        let managed_path = match managed_config_path {
            Some(path) => path.to_path_buf(),
            None => ManagedConfig::path()?,
        };
        let env_mode = SecretStoreMode::from_env_opt()?;

        let cfg_path = user_config_path.map_or_else(config_path, Path::to_path_buf);
        let user_patch_result = GlobalConfigPatch::load_from(&cfg_path);

        let managed_store = managed.overrides.secrets.store;
        let resolved_mode_without_user = managed_store
            .map(|mode| mode.unwrap_or(SecretStoreMode::Keyring))
            .or(env_mode);

        let user_patch = match (resolved_mode_without_user, user_patch_result) {
            (_, Ok(patch)) => Some(patch),
            (None, Err(error)) => return Err(error),
            (Some(SecretStoreMode::File), Err(error))
                if managed.overrides.home.is_none() && explicit_env_home().is_none() =>
            {
                return Err(MicrosandboxError::InvalidConfig(format!(
                    "{error}; set {MSB_HOME_ENV_VAR} explicitly alongside {SECRET_STORE_ENV_VAR}=file \
                     to select the file secret store directory while config.json is unreadable"
                )));
            }
            (Some(_), Err(_)) => None,
        };
        let user_store = user_patch.as_ref().and_then(|patch| patch.secrets.store);

        let home = resolve_ambient_home(
            managed.overrides.home,
            &managed_path,
            user_patch.and_then(|patch| patch.home),
            &cfg_path,
        )?;
        let secrets_dir = anchor_secrets_dir(home.join(SECRETS_SUBDIR))?;

        let status = Self::resolve(SecretStoreLayers {
            managed_store,
            managed_file: Some(managed_path),
            env_mode,
            defaults_store: user_store,
            defaults_file: Some(cfg_path),
            secrets_dir: secrets_dir.clone(),
        });

        Ok((status, secrets_dir))
    }

    fn new(
        mode: SecretStoreMode,
        source: SecretStoreSource,
        source_path: Option<PathBuf>,
        secrets_dir: PathBuf,
    ) -> Self {
        let file_dir = (mode == SecretStoreMode::File).then_some(secrets_dir);
        Self {
            mode,
            source,
            source_path,
            file_dir,
        }
    }
}

impl SecretNamespace {
    /// Select the owning namespace for a `SecretSource::Store` reference.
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
            Self::Managed => MANAGED_KEYRING_SERVICE,
        }
    }

    /// Directory name under `$MSB_HOME/secrets/` for file-backed storage.
    pub(crate) const fn subdir(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Managed => "managed",
        }
    }
}

impl SecretStore {
    /// Construct a store using the ambient configuration precedence
    /// (`managed.json` > `MSB_SECRET_STORE` > `config.json` > default `keyring`).
    pub(crate) fn from_ambient() -> MicrosandboxResult<Self> {
        let (status, secrets_dir) = SecretStoreStatus::resolve_ambient(None, None)?;
        Self::for_mode_with_secrets_dir(status.mode, secrets_dir)
    }

    /// Construct a store for an explicit `mode` and `secrets/` directory.
    pub(crate) fn for_mode_with_secrets_dir(
        mode: SecretStoreMode,
        secrets_dir: PathBuf,
    ) -> MicrosandboxResult<Self> {
        let file_store = match mode {
            SecretStoreMode::Keyring => anchor_secrets_dir(secrets_dir)
                .ok()
                .map(FileSecretStore::new),
            SecretStoreMode::File => Some(FileSecretStore::new(anchor_secrets_dir(secrets_dir)?)),
        };

        Ok(Self { mode, file_store })
    }

    /// Construct a file-backed store rooted at `secrets_dir`.
    #[cfg(test)]
    pub(crate) fn file(secrets_dir: PathBuf) -> Self {
        let dir = anchor_secrets_dir(secrets_dir).expect("anchor test secrets_dir");
        Self {
            mode: SecretStoreMode::File,
            file_store: Some(FileSecretStore::new(dir)),
        }
    }

    /// Active backend mode (`keyring` or `file`).
    pub(crate) fn mode(&self) -> SecretStoreMode {
        self.mode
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

    /// Verify a caller-supplied user entry before any store access.
    pub(crate) fn verify_user_entry(reference: &str, value: &str) -> MicrosandboxResult<()> {
        Self::verify_user_reference(reference)?;
        if value.is_empty() {
            return Err(MicrosandboxError::InvalidConfig(
                "secret store value must not be empty".to_string(),
            ));
        }

        Ok(())
    }

    /// Store `value` under `reference` in `namespace` only if no entry currently exists.
    ///
    /// Returns `Ok(true)` if stored, or `Ok(false)` if an entry already existed (without
    /// overwriting it). On file stores this is atomic at the filesystem layer; on OS keyrings
    /// check-and-set is serialized within the process.
    #[cfg(feature = "local")]
    pub(crate) fn set_if_absent(
        &self,
        namespace: SecretNamespace,
        reference: &str,
        value: &[u8],
    ) -> Result<bool, String> {
        match self.mode {
            SecretStoreMode::Keyring => {
                let _guard = KEYRING_TRANSFER_LOCK
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let keyring = KeyringStore::new(namespace.keyring_service());
                if keyring
                    .get(reference)
                    .map_err(with_headless_hint)?
                    .is_some()
                {
                    return Ok(false);
                }

                keyring.set(reference, value).map_err(with_headless_hint)?;
                Ok(true)
            }
            SecretStoreMode::File => self
                .file_store()?
                .set_if_absent(namespace, reference, value),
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
            SecretStoreMode::Keyring => {
                let _guard = KEYRING_TRANSFER_LOCK
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                KeyringStore::new(namespace.keyring_service())
                    .set(reference, value)
                    .map_err(with_headless_hint)
            }
            SecretStoreMode::File => self.file_store()?.set(namespace, reference, value),
        }
    }

    /// Read the bytes stored under `reference` in `namespace`, if present.
    pub(crate) fn get(
        &self,
        namespace: SecretNamespace,
        reference: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        match self.mode {
            SecretStoreMode::Keyring => KeyringStore::new(namespace.keyring_service())
                .get(reference)
                .map_err(with_headless_hint),
            SecretStoreMode::File => self.file_store()?.get(namespace, reference),
        }
    }

    /// Remove `reference` from `namespace`. Removing a missing entry succeeds.
    pub(crate) fn remove(&self, namespace: SecretNamespace, reference: &str) -> Result<(), String> {
        match self.mode {
            SecretStoreMode::Keyring => {
                let _guard = KEYRING_TRANSFER_LOCK
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                KeyringStore::new(namespace.keyring_service())
                    .remove(reference)
                    .map_err(with_headless_hint)
            }
            SecretStoreMode::File => self.file_store()?.remove(namespace, reference),
        }
    }

    /// Return whether an SDK-managed entry exists in the anchored file store without creating dirs.
    #[cfg(feature = "local")]
    pub(crate) fn contains_managed_file(&self, reference: &str) -> bool {
        self.file_store
            .as_ref()
            .is_some_and(|store| store.contains(SecretNamespace::Managed, reference))
    }

    /// Remove an SDK-managed entry directly from the OS keyring.
    #[cfg(feature = "local")]
    pub(crate) fn remove_managed_keyring(reference: &str) -> Result<(), String> {
        let _guard = KEYRING_TRANSFER_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        KeyringStore::new(SecretNamespace::Managed.keyring_service())
            .remove(reference)
            .map_err(with_headless_hint)
    }

    /// Validate that raw secret store bytes are valid, non-empty UTF-8.
    pub(crate) fn decode_utf8_non_empty<'a>(
        reference: &str,
        bytes: &'a [u8],
    ) -> Result<&'a str, String> {
        let value = str::from_utf8(bytes).map_err(|_| {
            format!("secret store reference `{reference}` does not contain valid UTF-8")
        })?;
        if value.is_empty() {
            return Err(format!("secret store reference `{reference}` is empty"));
        }

        Ok(value)
    }

    /// Resolve a `SecretSource::Store` reference from its owning namespace.
    pub(crate) fn resolve_reference(&self, reference: &str) -> Result<Zeroizing<String>, String> {
        Self::verify_reference(reference).map_err(|error| error.to_string())?;

        let namespace = SecretNamespace::for_reference(reference);
        let raw_value = self
            .get(namespace, reference)?
            .ok_or_else(|| self.missing_reference_error(namespace, reference))?;
        let value = Self::decode_utf8_non_empty(reference, raw_value.as_slice())?;

        Ok(Zeroizing::new(value.to_owned()))
    }

    fn file_store(&self) -> Result<&FileSecretStore, String> {
        self.file_store
            .as_ref()
            .ok_or_else(|| "file secret store directory is not initialized".to_string())
    }

    fn missing_hint(&self, namespace: SecretNamespace, reference: &str) -> Option<String> {
        match self.mode {
            SecretStoreMode::Keyring => {
                if !self.file_store.as_ref()?.contains(namespace, reference) {
                    return None;
                }

                Some(format!(
                    "an entry exists in the file secret store; \
                     set {SECRET_STORE_ENV_VAR}=file or configure `\"secrets\": {{\"store\": \"file\"}}` \
                     in config.json to use the file store"
                ))
            }
            SecretStoreMode::File => {
                if !matches!(
                    KeyringStore::new(namespace.keyring_service()).get(reference),
                    Ok(Some(_))
                ) {
                    return None;
                }

                Some(format!(
                    "an entry exists in the OS keyring; unset {SECRET_STORE_ENV_VAR} \
                     (or set {SECRET_STORE_ENV_VAR}=keyring / `\"secrets\": {{\"store\": \"keyring\"}}` \
                     in config.json) to use the OS keyring"
                ))
            }
        }
    }

    fn missing_reference_error(&self, namespace: SecretNamespace, reference: &str) -> String {
        let Some(hint) = self.missing_hint(namespace, reference) else {
            return format!("secret store reference `{reference}` was not found");
        };

        format!(
            "secret store reference `{reference}` was not found in the {}, but {hint}",
            self.mode.display_name()
        )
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

impl fmt::Display for SecretStoreSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Default => "default",
            Self::UserConfig => "config.json",
            Self::Env => SECRET_STORE_ENV_VAR,
            Self::ManagedConfig => "managed.json",
        };
        f.write_str(label)
    }
}

impl fmt::Display for SecretStoreStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.mode, self.source)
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

fn explicit_env_home() -> Option<PathBuf> {
    env::var_os(MSB_HOME_ENV_VAR)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn resolve_ambient_home(
    managed_home: Option<Option<PathBuf>>,
    managed_path: &Path,
    user_home: Option<Option<PathBuf>>,
    user_path: &Path,
) -> MicrosandboxResult<PathBuf> {
    if let Some(mut home) = managed_home {
        resolve_home_path(&mut home, Some(managed_path))?;
        return Ok(home.unwrap_or_else(resolve_home));
    }
    if let Some(mut home) = user_home {
        resolve_home_path(&mut home, Some(user_path))?;
        return Ok(home.unwrap_or_else(resolve_home));
    }
    Ok(resolve_home())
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
        "{error} (if no OS credential store is available in this environment, \
         set {SECRET_STORE_ENV_VAR}=file or configure `\"secrets\": {{\"store\": \"file\"}}` \
         in config.json to opt into owner-private file storage under $MSB_HOME/secrets/)"
    )
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::{env, fs, path};

    use super::{
        SECRET_STORE_ENV_VAR, SecretNamespace, SecretStore, SecretStoreMode, SecretStoreSource,
        SecretStoreStatus,
    };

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

    #[test]
    fn missing_reference_error_hints_from_configured_secrets_dir_without_creating_it() {
        let dir = tempfile::tempdir().unwrap();
        let secrets_dir = dir.path().join("custom-home").join("secrets");
        let reference = "msb-managed/cat/owner/entry";
        let secret_value = "never-leaked-in-error-hint";

        let keyring_store =
            SecretStore::for_mode_with_secrets_dir(SecretStoreMode::Keyring, secrets_dir.clone())
                .unwrap();

        // Missing from both stores yields the plain error and never creates secrets_dir.
        let plain = keyring_store.missing_reference_error(SecretNamespace::Managed, reference);
        assert_eq!(
            plain,
            format!("secret store reference `{reference}` was not found")
        );
        assert!(!secrets_dir.exists());

        // Present in the configured custom file store yields the mismatch hint without leaking the value.
        let file_store = SecretStore::file(secrets_dir);
        file_store
            .set(SecretNamespace::Managed, reference, secret_value.as_bytes())
            .unwrap();

        let hinted = keyring_store.missing_reference_error(SecretNamespace::Managed, reference);
        assert!(hinted.contains("OS keyring"));
        assert!(hinted.contains("file secret store"));
        assert!(hinted.contains("MSB_SECRET_STORE=file"));
        assert!(!hinted.contains(secret_value));
    }

    #[test]
    fn ambient_resolution_enforces_precedence_anchors_relative_home_and_fails_closed() {
        let _env_guard = crate::test_support::lock_env();
        let previous = [SECRET_STORE_ENV_VAR, "MSB_HOME"].map(|name| (name, env::var_os(name)));
        let _restore = scopeguard::guard(previous, |previous| {
            // SAFETY: the shared environment lock remains held during restoration.
            unsafe {
                for (name, value) in previous {
                    match value {
                        Some(value) => env::set_var(name, value),
                        None => env::remove_var(name),
                    }
                }
            }
        });
        // SAFETY: environment-dependent SDK tests hold the shared lock.
        unsafe {
            env::remove_var(SECRET_STORE_ENV_VAR);
            env::remove_var("MSB_HOME");
        }

        let dir = tempfile::tempdir().unwrap();
        let cfg_dir = dir.path().join("cfg");
        fs::create_dir_all(&cfg_dir).unwrap();
        let user_cfg = cfg_dir.join("config.json");
        let managed_cfg = dir.path().join("managed.json");

        // Missing user/managed files default to keyring.
        let (status, _) =
            SecretStoreStatus::resolve_ambient(Some(&user_cfg), Some(&managed_cfg)).unwrap();
        assert_eq!(status.mode, SecretStoreMode::Keyring);
        assert_eq!(status.source, SecretStoreSource::Default);
        assert!(!status.is_managed());
        assert_eq!(status.file_dir, None);

        // User config selects file mode and anchors relative `home` to config.json's parent dir.
        fs::write(
            &user_cfg,
            r#"{"home": "./nested-home", "secrets": {"store": "file"}}"#,
        )
        .unwrap();
        let (status, secrets_dir) =
            SecretStoreStatus::resolve_ambient(Some(&user_cfg), Some(&managed_cfg)).unwrap();
        assert_eq!(status.mode, SecretStoreMode::File);
        assert_eq!(status.source, SecretStoreSource::UserConfig);
        assert_eq!(status.source_path.as_deref(), Some(user_cfg.as_path()));
        let expected_dir = path::absolute(cfg_dir.join("nested-home").join("secrets")).unwrap();
        assert_eq!(secrets_dir, expected_dir);
        assert_eq!(status.file_dir.as_deref(), Some(expected_dir.as_path()));

        // Empty MSB_SECRET_STORE falls through to config.json.
        // SAFETY: environment-dependent SDK tests hold the shared lock.
        unsafe { env::set_var(SECRET_STORE_ENV_VAR, "") };
        let (status, _) =
            SecretStoreStatus::resolve_ambient(Some(&user_cfg), Some(&managed_cfg)).unwrap();
        assert_eq!(status.mode, SecretStoreMode::File);
        assert_eq!(status.source, SecretStoreSource::UserConfig);

        // Explicit MSB_SECRET_STORE overrides config.json.
        // SAFETY: environment-dependent SDK tests hold the shared lock.
        unsafe { env::set_var(SECRET_STORE_ENV_VAR, "keyring") };
        let (status, _) =
            SecretStoreStatus::resolve_ambient(Some(&user_cfg), Some(&managed_cfg)).unwrap();
        assert_eq!(status.mode, SecretStoreMode::Keyring);
        assert_eq!(status.source, SecretStoreSource::Env);
        assert_eq!(status.file_dir, None);

        // Managed policy overrides both config.json and MSB_SECRET_STORE.
        fs::write(
            &managed_cfg,
            r#"{"overrides": {"secrets": {"store": "file"}}}"#,
        )
        .unwrap();
        let (status, _) =
            SecretStoreStatus::resolve_ambient(Some(&user_cfg), Some(&managed_cfg)).unwrap();
        assert_eq!(status.mode, SecretStoreMode::File);
        assert_eq!(status.source, SecretStoreSource::ManagedConfig);
        assert_eq!(status.source_path.as_deref(), Some(managed_cfg.as_path()));
        assert!(status.is_managed());

        // Managed null clear resets to keyring even when MSB_SECRET_STORE=file.
        // SAFETY: environment-dependent SDK tests hold the shared lock.
        unsafe { env::set_var(SECRET_STORE_ENV_VAR, "file") };
        fs::write(
            &managed_cfg,
            r#"{"overrides": {"secrets": {"store": null}}}"#,
        )
        .unwrap();
        let (status, _) =
            SecretStoreStatus::resolve_ambient(Some(&user_cfg), Some(&managed_cfg)).unwrap();
        assert_eq!(status.mode, SecretStoreMode::Keyring);
        assert_eq!(status.source, SecretStoreSource::ManagedConfig);
        assert!(status.is_managed());

        // Invalid MSB_SECRET_STORE fails closed even when managed.json sets a store.
        // SAFETY: environment-dependent SDK tests hold the shared lock.
        unsafe { env::set_var(SECRET_STORE_ENV_VAR, "plaintext") };
        assert!(SecretStoreStatus::resolve_ambient(Some(&user_cfg), Some(&managed_cfg)).is_err());

        // Corrupt config.json fails closed when MSB_SECRET_STORE is unset and managed omits store.
        fs::remove_file(&managed_cfg).unwrap();
        fs::write(&user_cfg, "not valid json").unwrap();
        // SAFETY: environment-dependent SDK tests hold the shared lock.
        unsafe { env::remove_var(SECRET_STORE_ENV_VAR) };
        assert!(SecretStoreStatus::resolve_ambient(Some(&user_cfg), Some(&managed_cfg)).is_err());

        // Corrupt config.json + MSB_SECRET_STORE=file with MSB_HOME unset fails closed rather
        // than redirecting file operations to the default home.
        // SAFETY: environment-dependent SDK tests hold the shared lock.
        unsafe { env::set_var(SECRET_STORE_ENV_VAR, "file") };
        let error = SecretStoreStatus::resolve_ambient(Some(&user_cfg), Some(&managed_cfg))
            .unwrap_err()
            .to_string();
        assert!(error.contains("MSB_HOME"));

        // Explicit MSB_HOME makes the recovery destination unambiguous.
        let recovery_home = dir.path().join("recovery-home");
        // SAFETY: environment-dependent SDK tests hold the shared lock.
        unsafe { env::set_var("MSB_HOME", &recovery_home) };
        let (status, secrets_dir) =
            SecretStoreStatus::resolve_ambient(Some(&user_cfg), Some(&managed_cfg)).unwrap();
        let expected_recovery = path::absolute(recovery_home.join("secrets")).unwrap();
        assert_eq!(status.mode, SecretStoreMode::File);
        assert_eq!(status.source, SecretStoreSource::Env);
        assert_eq!(secrets_dir, expected_recovery);
        assert_eq!(
            status.file_dir.as_deref(),
            Some(expected_recovery.as_path())
        );

        // Keyring recovery works against corrupt config.json without MSB_HOME.
        // SAFETY: environment-dependent SDK tests hold the shared lock.
        unsafe {
            env::remove_var("MSB_HOME");
            env::set_var(SECRET_STORE_ENV_VAR, "keyring");
        }
        let (status, _) =
            SecretStoreStatus::resolve_ambient(Some(&user_cfg), Some(&managed_cfg)).unwrap();
        assert_eq!(status.mode, SecretStoreMode::Keyring);
        assert_eq!(status.source, SecretStoreSource::Env);
    }
}
