//! Registry configuration, layered pull options, and credential resolution.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
};

#[cfg(feature = "local")]
use docker_credential::{CredentialRetrievalError, DockerCredential};
use microsandbox_types::ConfigPatch;
use microsandbox_types::RegistryAuth;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[cfg(test)]
use super::layers::BackendConfig;
use super::{GlobalConfig, GlobalConfigPatch, layers::Overlay};
use crate::secret_store::{FileSecretStore, keyring::KeyringStore};
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Service name for microsandbox-managed registry credentials in the OS keyring.
const REGISTRY_KEYRING_SERVICE: &str = "dev.microsandbox.registry";

/// Maximum byte size accepted for a `{home}/secrets/registries/<secret_name>` credential file.
const MAX_REGISTRY_SECRET_BYTES: usize = 64 * 1024;

/// Names under which Docker Hub may be configured, in lookup order.
const DOCKER_HUB_ALIASES: [&str; 3] = ["docker.io", "index.docker.io", "registry-1.docker.io"];

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Registry configuration.
///
/// Example:
/// ```json
/// {
///   "registries": {
///     "ca_certs": "/path/to/corporate-ca.pem",
///     "hosts": {
///       "localhost:5050": { "insecure": true },
///       "ghcr.io": {
///         "auth": { "username": "user", "store": "keyring" }
///       }
///     },
///     "mirrors": {
///       "docker.io": ["https://harbor.example.com/dockerhub-proxy"]
///     }
///   }
/// }
/// ```
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
#[derive(ConfigPatch)]
#[config_patch(serde)]
pub struct RegistriesConfig {
    /// Path to a PEM file containing additional CA root certificates to trust.
    ///
    /// Applies globally to all registry connections.
    pub ca_certs: Option<PathBuf>,

    /// Per-registry settings keyed by hostname.
    #[serde(default)]
    #[config_patch(nested, merge)]
    pub hosts: HashMap<String, RegistryEntry>,

    /// Pull-through mirrors keyed by the registry hostname they stand in for.
    ///
    /// Each entry is `[scheme://]host[:port][/path]`. Mirrors are tried in order before the
    /// registry itself, which remains the final fallback. An `http://` scheme selects plain
    /// HTTP. Credentials and other per-host settings for a mirror come from its own
    /// `hosts` entry.
    #[serde(default)]
    #[config_patch(merge)]
    pub mirrors: HashMap<String, Vec<String>>,
}

/// Configuration for a single OCI registry.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
#[derive(ConfigPatch)]
#[config_patch(serde)]
pub struct RegistryEntry {
    /// Authentication credentials.
    #[serde(default)]
    pub auth: Option<RegistryAuthEntry>,

    /// Access this registry over plain HTTP instead of HTTPS.
    #[serde(default)]
    pub insecure: bool,
}

/// Authentication credentials for a registry entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryAuthEntry {
    /// Registry username.
    pub username: String,

    /// Credential source metadata for interactive local auth.
    pub store: Option<RegistryCredentialStore>,

    /// Environment variable containing the password/token.
    pub password_env: Option<String>,

    /// Secret name — password is read from `{home}/secrets/registries/<secret_name>`.
    pub secret_name: Option<String>,
}

/// Credential source metadata for registry auth entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryCredentialStore {
    /// Credential is stored in the OS keyring.
    Keyring,
}

/// Per-pull registry options, applied above user configuration and below managed settings.
#[derive(Default)]
pub struct RegistryOptions {
    /// Explicit credentials for this pull.
    pub auth: Option<RegistryAuth>,
    /// Request plain HTTP access for this registry.
    pub insecure: bool,
    /// Additional PEM-encoded root certificates.
    pub ca_certs: Vec<Vec<u8>>,
    /// Additional PEM files. Only surviving certificate sources are read.
    pub ca_cert_files: Vec<PathBuf>,
}

/// Registry connection settings after all configuration layers have been applied.
pub struct RegistryConfig {
    /// Resolved credentials.
    pub auth: RegistryAuth,
    /// Resolved PEM-encoded root certificates.
    pub ca_certs: Vec<Vec<u8>>,
    /// Registry hosts that use plain HTTP.
    pub insecure_registries: Vec<String>,
    /// Pull-through mirrors to try, in order, before the registry itself.
    pub mirrors: Vec<RegistryMirror>,
}

/// A pull-through registry mirror with its credentials resolved.
#[derive(Debug, Clone)]
pub struct RegistryMirror {
    /// Registry hostname this mirror stands in for.
    pub upstream: String,
    /// Mirror host, with an optional port.
    pub registry: String,
    /// Repository path prepended to the original repository. Empty for a host-level mirror.
    pub repository_prefix: String,
    /// Resolved credentials for the mirror host.
    pub auth: RegistryAuth,
    /// Access the mirror over plain HTTP instead of HTTPS.
    pub insecure: bool,
}

/// A configured mirror location split into the parts a pull needs.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct MirrorLocation {
    pub(crate) registry: String,
    pub(crate) repository_prefix: String,
    pub(crate) insecure: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct KeyringRegistryCredential {
    username: String,
    password: String,
}

#[derive(Clone, Default, ConfigPatch)]
pub(crate) struct RegistrySettings {
    auth: AuthSource,
    insecure: bool,
    #[config_patch(merge)]
    ca_certs: Vec<Certificate>,
}

#[derive(Debug, Clone, Default)]
enum AuthSource {
    #[default]
    Automatic,
    Configured,
    Explicit(RegistryAuth),
}

#[derive(Debug, Clone)]
enum Certificate {
    File(PathBuf),
    Pem(Vec<u8>),
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl GlobalConfig {
    /// Load additional CA root certificates from `registries.ca_certs`.
    ///
    /// Returns an empty vec if no path is configured.
    pub async fn resolve_ca_certs(&self) -> MicrosandboxResult<Vec<Vec<u8>>> {
        match &self.registries.ca_certs {
            Some(path) => Ok(vec![Certificate::read_file(path).await?]),
            None => Ok(Vec::new()),
        }
    }

    /// Return all registry hostnames configured as insecure (plain HTTP).
    pub fn insecure_registries(&self) -> Vec<String> {
        self.registries
            .hosts
            .iter()
            .filter(|(_, entry)| entry.insecure)
            .map(|(hostname, _)| hostname.clone())
            .collect()
    }

    /// Parse the mirrors configured for a registry hostname, in the order they are tried.
    ///
    /// Docker Hub is matched under any of its usual names. Returns an error naming the
    /// entry when a mirror location is malformed.
    pub(crate) fn registry_mirror_locations(
        &self,
        hostname: &str,
    ) -> MicrosandboxResult<Vec<MirrorLocation>> {
        let locations = MirrorLocation::lookup(&self.registries.mirrors, hostname)?;

        Ok(locations.unwrap_or_default())
    }

    /// Resolve registry authentication for a given hostname.
    ///
    /// Resolution order:
    /// 1. OS keyring (interactive CLI login, when the `keyring` feature is enabled)
    /// 2. `registries.<hostname>.auth` in this config
    /// 3. Docker credential store/config
    /// 4. Anonymous
    ///
    /// Returns `Anonymous` if no entry matches.
    pub fn resolve_registry_auth(&self, hostname: &str) -> MicrosandboxResult<RegistryAuth> {
        #[cfg(feature = "keyring")]
        {
            match KeyringRegistryCredential::load(hostname) {
                Ok(Some(auth)) => return Ok(auth.into()),
                Ok(None) => {}
                Err(error) => {
                    tracing::debug!(registry = hostname, error = %error, "failed to resolve registry auth from OS keyring");
                }
            }
        }

        if let Some(auth) = self.resolve_configured_registry_auth(hostname)? {
            return Ok(auth);
        }

        #[cfg(feature = "local")]
        if let Some(auth) =
            resolve_registry_auth_with_lookup(hostname, docker_credential::get_credential)
        {
            return Ok(auth);
        }

        Ok(RegistryAuth::Anonymous)
    }

    fn resolve_configured_registry_auth(
        &self,
        hostname: &str,
    ) -> MicrosandboxResult<Option<RegistryAuth>> {
        let entry = match self
            .registries
            .hosts
            .get(hostname)
            .and_then(|e| e.auth.as_ref())
        {
            Some(entry) => entry,
            None => return Ok(None),
        };

        entry.resolve(hostname, &self.secrets_dir()).map(Some)
    }
}

impl MirrorLocation {
    /// Parse the mirrors `mirrors` lists for a registry hostname.
    ///
    /// Docker Hub is matched under any of its usual names. Returns `None` when `mirrors`
    /// says nothing about the registry, which differs from an explicitly empty list.
    pub(crate) fn lookup(
        mirrors: &HashMap<String, Vec<String>>,
        hostname: &str,
    ) -> MicrosandboxResult<Option<Vec<Self>>> {
        let aliases: &[&str] = if DOCKER_HUB_ALIASES.contains(&hostname) {
            &DOCKER_HUB_ALIASES
        } else {
            &[hostname]
        };

        let configured = aliases.iter().find_map(|alias| mirrors.get(*alias));
        let Some(configured) = configured else {
            return Ok(None);
        };

        let mut locations = Vec::with_capacity(configured.len());
        for location in configured {
            locations.push(Self::parse(hostname, location)?);
        }

        Ok(Some(locations))
    }

    /// Split `[scheme://]host[:port][/path]` into a host, repository prefix, and protocol.
    fn parse(upstream: &str, location: &str) -> MicrosandboxResult<Self> {
        let invalid = |reason: &str| {
            MicrosandboxError::InvalidConfig(format!(
                "registry mirror `{location}` for {upstream}: {reason}"
            ))
        };

        let (insecure, address) = match location.split_once("://") {
            Some(("https", address)) => (false, address),
            Some(("http", address)) => (true, address),
            Some((scheme, _)) => {
                return Err(invalid(&format!(
                    "unsupported scheme `{scheme}`; use `https` or `http`"
                )));
            }
            None => (false, location),
        };

        let address = address.trim_end_matches('/');
        let (registry, repository_prefix) = address.split_once('/').unwrap_or((address, ""));

        if registry.is_empty() {
            return Err(invalid("missing registry host"));
        }

        let is_host_char =
            |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']');
        if !registry.chars().all(is_host_char) {
            return Err(invalid("registry host must be `host` or `host:port`"));
        }

        let is_path_char =
            |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-');
        let valid_prefix = repository_prefix.is_empty()
            || repository_prefix
                .split('/')
                .all(|segment| !segment.is_empty() && segment.chars().all(is_path_char));
        if !valid_prefix {
            return Err(invalid(
                "path must be lowercase repository components separated by `/`",
            ));
        }

        Ok(Self {
            registry: registry.to_owned(),
            repository_prefix: repository_prefix.to_owned(),
            insecure,
        })
    }
}

impl RegistryConfig {
    /// Try `mirrors` before the registry, reaching plain-HTTP mirrors without TLS.
    pub(crate) fn with_mirrors(mut self, mirrors: Vec<RegistryMirror>) -> Self {
        for mirror in &mirrors {
            if mirror.insecure && !self.insecure_registries.contains(&mirror.registry) {
                self.insecure_registries.push(mirror.registry.clone());
            }
        }

        self.mirrors = mirrors;
        self
    }
}

impl RegistryAuthEntry {
    fn resolve(&self, hostname: &str, secrets_dir: &Path) -> MicrosandboxResult<RegistryAuth> {
        let password = match (
            self.store,
            self.password_env.as_deref(),
            self.secret_name.as_deref(),
        ) {
            (Some(RegistryCredentialStore::Keyring), None, None) => {
                return match KeyringRegistryCredential::load(hostname) {
                    Ok(Some(auth)) => Ok(auth.into()),
                    Ok(None) => Err(MicrosandboxError::InvalidConfig(format!(
                        "registry auth for {hostname}: OS keyring entry is missing"
                    ))),
                    Err(error) => Err(MicrosandboxError::InvalidConfig(format!(
                        "registry auth for {hostname}: failed to read OS keyring entry: {error}"
                    ))),
                };
            }
            (None, Some(env_var), None) => std::env::var(env_var).map_err(|_| {
                MicrosandboxError::InvalidConfig(format!(
                    "registry auth for {hostname}: environment variable `{env_var}` is not set"
                ))
            })?,
            (None, None, Some(secret_name)) => {
                let registries_dir = secrets_dir.join("registries");
                let raw = FileSecretStore::read_verified_private_file(
                    &registries_dir,
                    secret_name,
                    MAX_REGISTRY_SECRET_BYTES,
                )
                .map_err(|error| {
                    MicrosandboxError::InvalidConfig(format!(
                        "registry auth for {hostname}: {error}"
                    ))
                })?;

                let text = Zeroizing::new(String::from_utf8(raw.to_vec()).map_err(|_| {
                    MicrosandboxError::InvalidConfig(format!(
                        "registry auth for {hostname}: secret `{secret_name}` is not valid UTF-8"
                    ))
                })?);
                text.trim().to_string()
            }
            (None, None, None) => {
                return Err(MicrosandboxError::InvalidConfig(format!(
                    "registry auth for {hostname}: entry has no credential source"
                )));
            }
            _ => {
                return Err(MicrosandboxError::InvalidConfig(format!(
                    "registry auth for {hostname}: entry defines multiple credential sources"
                )));
            }
        };

        Ok(RegistryAuth::Basic {
            username: self.username.clone(),
            password,
        })
    }
}

impl KeyringRegistryCredential {
    fn load(hostname: &str) -> Result<Option<Self>, String> {
        let Some(payload) = KeyringStore::new(REGISTRY_KEYRING_SERVICE).get(hostname)? else {
            return Ok(None);
        };

        serde_json::from_slice::<Self>(&payload)
            .map(Some)
            .map_err(|e| format!("failed to decode OS credential for `{hostname}`: {e}"))
    }

    fn save(&self, hostname: &str) -> Result<(), String> {
        let payload = zeroize::Zeroizing::new(serde_json::to_vec(self).map_err(|e| {
            format!("failed to serialize keyring credential for `{hostname}`: {e}")
        })?);
        KeyringStore::new(REGISTRY_KEYRING_SERVICE).set(hostname, &payload)
    }

    fn delete(hostname: &str) -> Result<(), String> {
        KeyringStore::new(REGISTRY_KEYRING_SERVICE).remove(hostname)
    }
}

impl RegistrySettings {
    /// Resolve the selected sources after all registry patches have been composed.
    pub(crate) async fn resolve(
        self,
        hostname: &str,
        config: &GlobalConfig,
    ) -> MicrosandboxResult<RegistryConfig> {
        let auth = self.auth.resolve(hostname, config)?;
        let mut ca_certs = Vec::with_capacity(self.ca_certs.len());
        for cert in self.ca_certs {
            ca_certs.push(cert.resolve().await?);
        }
        let mut insecure_registries = config.insecure_registries();
        insecure_registries.retain(|host| host != hostname);
        if self.insecure {
            insecure_registries.push(hostname.to_owned());
        }
        Ok(RegistryConfig {
            auth,
            ca_certs,
            insecure_registries,
            mirrors: Vec::new(),
        })
    }

    /// Resolve only the credentials selected for `hostname`.
    pub(crate) fn resolve_auth(
        self,
        hostname: &str,
        config: &GlobalConfig,
    ) -> MicrosandboxResult<RegistryAuth> {
        self.auth.resolve(hostname, config)
    }
}

impl AuthSource {
    fn resolve(self, hostname: &str, config: &GlobalConfig) -> MicrosandboxResult<RegistryAuth> {
        match self {
            Self::Automatic => config.resolve_registry_auth(hostname),
            Self::Configured => Ok(config
                .resolve_configured_registry_auth(hostname)?
                .unwrap_or(RegistryAuth::Anonymous)),
            Self::Explicit(auth) => Ok(auth),
        }
    }
}

impl Certificate {
    async fn resolve(self) -> MicrosandboxResult<Vec<u8>> {
        match self {
            Self::Pem(bytes) => Ok(bytes),
            Self::File(path) => Self::read_file(&path).await,
        }
    }

    async fn read_file(path: &Path) -> MicrosandboxResult<Vec<u8>> {
        tokio::fs::read(path).await.map_err(|error| {
            MicrosandboxError::InvalidConfig(format!(
                "failed to read CA certs from `{}`: {error}",
                path.display()
            ))
        })
    }
}

impl RegistrySettingsPatch {
    /// Convert saved TLS settings without changing normal credential lookup.
    pub(crate) fn from_defaults(global: &GlobalConfigPatch, hostname: &str) -> Self {
        let registries = &global.registries;
        let mut patch = Self::new();
        if let Some(configured) = &registries.ca_certs {
            // An explicit null replaces lower certificate sources with an empty list.
            patch.replace_ca_certs_mut(configured.iter().cloned().map(Certificate::File).collect());
        }
        if let Some(host) = registries.get_hosts().and_then(|hosts| hosts.get(hostname))
            && let Some(insecure) = host.insecure
        {
            patch.insecure_mut(insecure);
        }
        patch
    }

    /// Whether managed config explicitly requires TLS for `hostname`.
    pub(crate) fn managed_requires_tls(global: &GlobalConfigPatch, hostname: &str) -> bool {
        let host = global
            .registries
            .get_hosts()
            .and_then(|hosts| hosts.get(hostname));

        host.and_then(|host| host.insecure) == Some(false)
    }

    /// Explicit managed auth, including null, suppresses ambient and per-call credentials.
    pub(crate) fn from_managed(global: &GlobalConfigPatch, hostname: &str) -> Self {
        let mut patch = Self::from_defaults(global, hostname);
        if let Some(host) = global
            .registries
            .get_hosts()
            .and_then(|hosts| hosts.get(hostname))
            && host.auth.is_some()
        {
            patch.auth_mut(AuthSource::Configured);
        }
        patch
    }

    /// Preserve per-pull credentials and append the caller's certificate sources.
    pub(crate) fn from_options(options: RegistryOptions) -> Self {
        let ca_certs = options
            .ca_certs
            .into_iter()
            .map(Certificate::Pem)
            .chain(options.ca_cert_files.into_iter().map(Certificate::File))
            .collect();
        let mut patch = Self::new().ca_certs(ca_certs);
        if let Some(auth) = options.auth {
            patch.auth_mut(AuthSource::Explicit(auth));
        }
        if options.insecure {
            patch.insecure_mut(true);
        }
        patch
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Overlay for RegistrySettingsPatch {
    fn overlay(self, higher: Self) -> Self {
        self.overlay(higher)
    }
}

#[cfg(feature = "local")]
impl From<RegistryMirror> for microsandbox_image::RegistryMirror {
    fn from(mirror: RegistryMirror) -> Self {
        Self {
            upstream: mirror.upstream,
            registry: mirror.registry,
            repository_prefix: mirror.repository_prefix,
            auth: mirror.auth,
        }
    }
}

impl From<KeyringRegistryCredential> for RegistryAuth {
    fn from(credential: KeyringRegistryCredential) -> Self {
        Self::Basic {
            username: credential.username,
            password: credential.password,
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Store registry credentials in the OS keyring for interactive local use.
pub fn set_registry_keyring_auth(
    hostname: &str,
    username: &str,
    password: &str,
) -> MicrosandboxResult<()> {
    KeyringRegistryCredential {
        username: username.to_owned(),
        password: password.to_owned(),
    }
    .save(hostname)
    .map_err(MicrosandboxError::Custom)
}

/// Load registry credentials from the OS keyring, if present.
pub fn get_registry_keyring_auth(hostname: &str) -> MicrosandboxResult<Option<RegistryAuth>> {
    KeyringRegistryCredential::load(hostname)
        .map(|credential| credential.map(Into::into))
        .map_err(MicrosandboxError::Custom)
}

/// Delete registry credentials from the OS keyring if they exist.
pub fn delete_registry_keyring_auth(hostname: &str) -> MicrosandboxResult<()> {
    KeyringRegistryCredential::delete(hostname).map_err(MicrosandboxError::Custom)
}

#[cfg(feature = "local")]
fn resolve_registry_auth_with_lookup<F>(hostname: &str, mut lookup: F) -> Option<RegistryAuth>
where
    F: FnMut(&str) -> Result<DockerCredential, CredentialRetrievalError>,
{
    for server in docker_credential_servers(hostname) {
        match lookup(&server) {
            Ok(DockerCredential::UsernamePassword(username, password))
                if username.is_empty() && password.is_empty() => {}
            Ok(DockerCredential::UsernamePassword(username, password)) => {
                tracing::debug!(registry = hostname, server = %server, "resolved registry auth from Docker credentials");
                return Some(RegistryAuth::Basic { username, password });
            }
            Ok(DockerCredential::IdentityToken(_)) => {
                tracing::debug!(registry = hostname, server = %server, "ignoring Docker identity token for registry auth");
            }
            Err(CredentialRetrievalError::NoCredentialConfigured)
            | Err(CredentialRetrievalError::ConfigNotFound)
            | Err(CredentialRetrievalError::ConfigReadError) => {}
            Err(error) => {
                tracing::debug!(registry = hostname, server = %server, ?error, "failed to resolve Docker registry credentials");
            }
        }
    }

    None
}

#[cfg(feature = "local")]
fn docker_credential_servers(hostname: &str) -> Vec<String> {
    let mut servers = vec![hostname.to_string(), format!("https://{hostname}")];

    if matches!(
        hostname,
        "docker.io" | "index.docker.io" | "registry-1.docker.io"
    ) {
        servers.extend([
            "index.docker.io".to_string(),
            "https://index.docker.io".to_string(),
            "https://index.docker.io/v1/".to_string(),
            "registry-1.docker.io".to_string(),
            "https://registry-1.docker.io".to_string(),
        ]);
    }

    dedupe_strings(&mut servers);
    servers
}

#[cfg(feature = "local")]
fn dedupe_strings(values: &mut Vec<String>) {
    let mut deduped = Vec::new();
    for value in values.drain(..) {
        if !deduped.iter().any(|existing| existing == &value) {
            deduped.push(value);
        }
    }
    *values = deduped;
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(all(test, feature = "local"))]
mod tests {
    #[cfg(unix)]
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::{collections::VecDeque, fs};

    use super::*;
    use crate::config::PathsConfig;

    fn basic(user: &str) -> RegistryAuth {
        RegistryAuth::Basic {
            username: user.into(),
            password: "token".into(),
        }
    }

    #[tokio::test]
    async fn managed_tls_only_preserves_credentials_and_other_host_fields() {
        let user = serde_json::from_str(
            r#"{"registries":{"hosts":{"registry.example":{
            "auth":{"username":"employee","password_env":"EMPLOYEE_TOKEN"},"insecure":true
        }}}}"#,
        )
        .unwrap();
        let managed = serde_json::from_str(
            r#"{"registries":{"hosts":{"registry.example":{"insecure":false}}}}"#,
        )
        .unwrap();
        let layers = BackendConfig::new(user, managed);
        let entry = &layers.resolved_config().registries.hosts["registry.example"];
        assert_eq!(entry.auth.as_ref().unwrap().username, "employee");
        assert!(!entry.insecure);
        let automatic = layers
            .registry_layers("registry.example")
            .options(RegistrySettingsPatch::from_options(
                RegistryOptions::default(),
            ))
            .build()
            .into_config();
        assert!(
            matches!(automatic.auth, AuthSource::Automatic),
            "keyring and Docker lookup must remain enabled"
        );
        let config = layers
            .registry_layers("registry.example")
            .options(RegistrySettingsPatch::from_options(RegistryOptions {
                auth: Some(basic("employee")),
                insecure: true,
                ..Default::default()
            }))
            .build()
            .into_config()
            .resolve("registry.example", layers.resolved_config())
            .await
            .unwrap();
        assert!(
            matches!(config.auth, RegistryAuth::Basic { username, .. } if username == "employee")
        );
        assert!(config.insecure_registries.is_empty());
    }

    #[tokio::test]
    async fn ordinary_options_append_certificates_and_override_auth() {
        let dir = tempfile::tempdir().unwrap();
        let user_ca = dir.path().join("user.pem");
        let cli_ca = dir.path().join("cli.pem");
        std::fs::write(&user_ca, b"user").unwrap();
        std::fs::write(&cli_ca, b"cli").unwrap();
        let global: GlobalConfigPatch = serde_json::from_value(serde_json::json!({
            "registries": {
                "ca_certs": user_ca,
                "hosts": {"registry.example": {"auth": {"username": "unused"}}}
            }
        }))
        .unwrap();
        let layers = BackendConfig::new(global, Default::default());
        let config = layers
            .registry_layers("registry.example")
            .options(RegistrySettingsPatch::from_options(RegistryOptions {
                auth: Some(basic("explicit")),
                insecure: true,
                ca_certs: vec![b"sdk".to_vec(), b"sdk".to_vec()],
                ca_cert_files: vec![cli_ca],
            }))
            .build()
            .into_config()
            .resolve("registry.example", layers.resolved_config())
            .await
            .unwrap();
        assert!(
            matches!(config.auth, RegistryAuth::Basic { username, .. } if username == "explicit")
        );
        assert_eq!(
            config.ca_certs,
            [
                b"user".to_vec(),
                b"sdk".to_vec(),
                b"sdk".to_vec(),
                b"cli".to_vec()
            ]
        );
        assert_eq!(config.insecure_registries, ["registry.example"]);
    }

    #[tokio::test]
    async fn managed_certificates_and_host_replace_all_per_call_options() {
        let dir = tempfile::tempdir().unwrap();
        let admin_ca = dir.path().join("admin.pem");
        std::fs::write(&admin_ca, b"admin").unwrap();
        for path in [Some(admin_ca), None] {
            let user: GlobalConfigPatch = serde_json::from_value(serde_json::json!({
                "registries": {
                    "ca_certs": dir.path().join("missing-user.pem"),
                    "hosts": {"other.example": {"insecure": true}}
                }
            }))
            .unwrap();
            let managed = serde_json::from_value(serde_json::json!({
                "registries": {"ca_certs": path, "hosts": {"registry.example": {"auth": null, "insecure": false}}}
            }))
            .unwrap();
            let layers = BackendConfig::new(user, managed);
            let config = layers
                .registry_layers("registry.example")
                .options(RegistrySettingsPatch::from_options(RegistryOptions {
                    auth: Some(basic("discarded")),
                    insecure: true,
                    ca_certs: vec![b"discarded".to_vec()],
                    ca_cert_files: vec![dir.path().join("missing-cli.pem")],
                }))
                .build()
                .into_config()
                .resolve("registry.example", layers.resolved_config())
                .await
                .unwrap();
            assert!(matches!(config.auth, RegistryAuth::Anonymous));
            assert_eq!(
                config.ca_certs,
                if path.is_some() {
                    vec![b"admin".to_vec()]
                } else {
                    Vec::new()
                }
            );
            assert_eq!(config.insecure_registries, ["other.example"]);
        }
    }

    #[tokio::test]
    async fn managed_credentials_are_resolved_after_layering() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("registries")).unwrap();
        let managed = serde_json::from_value(serde_json::json!({
            "paths": {"secrets": dir.path()},
            "registries": {"hosts": {"registry.example": {
                "auth": {"username": "admin", "secret_name": "admin"}
            }}}
        }))
        .unwrap();
        let layers = BackendConfig::new(Default::default(), managed);
        let settings = layers
            .registry_layers("registry.example")
            .options(RegistrySettingsPatch::from_options(RegistryOptions {
                auth: Some(basic("discarded")),
                ..Default::default()
            }))
            .build()
            .into_config();
        let secret_path = dir.path().join("registries/admin");
        fs::write(&secret_path, b"admin-token").unwrap();
        #[cfg(unix)]
        fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o600)).unwrap();
        let config = settings
            .resolve("registry.example", layers.resolved_config())
            .await
            .unwrap();
        assert!(
            matches!(config.auth, RegistryAuth::Basic { username, password }
            if username == "admin" && password == "admin-token")
        );
    }

    #[tokio::test]
    async fn invalid_managed_auth_does_not_fall_back_to_explicit_credentials() {
        let managed = serde_json::from_str(
            r#"{"registries":{"hosts":{"registry.example":{
            "auth":{"username":"invalid"}
        }}}}"#,
        )
        .unwrap();
        let layers = BackendConfig::new(Default::default(), managed);
        assert!(
            layers
                .registry_layers("registry.example")
                .options(RegistrySettingsPatch::from_options(RegistryOptions {
                    auth: Some(basic("explicit")),
                    ..Default::default()
                }))
                .build()
                .into_config()
                .resolve("registry.example", layers.resolved_config())
                .await
                .is_err()
        );
    }

    #[test]
    fn projection_preserves_whole_host_map_replacement_and_repeated_calls() {
        let mut user = GlobalConfigPatch::new();
        user.registries.hosts_mut(HashMap::from([(
            "registry.example".into(),
            RegistryEntry {
                insecure: true,
                ..Default::default()
            }
            .into(),
        )]));
        let mut options = GlobalConfigPatch::new();
        options.registries.replace_hosts_mut(HashMap::new());
        let layers = BackendConfig::new(user.overlay(options), Default::default());
        assert!(
            !layers
                .registry_layers("registry.example")
                .options(RegistrySettingsPatch::from_options(
                    RegistryOptions::default()
                ))
                .build()
                .into_config()
                .insecure
        );
        assert!(
            layers
                .registry_layers("registry.example")
                .options(RegistrySettingsPatch::from_options(RegistryOptions {
                    insecure: true,
                    ..Default::default()
                }))
                .build()
                .into_config()
                .insecure
        );
        assert!(
            !layers
                .registry_layers("registry.example")
                .options(RegistrySettingsPatch::from_options(
                    RegistryOptions::default()
                ))
                .build()
                .into_config()
                .insecure
        );
    }

    #[test]
    fn registry_source_field_matrix() {
        use serde_json::json;
        for managed in [false, true] {
            for auth in [
                json!({}),
                json!({"auth":null}),
                json!({"auth":{"username":"employee","password_env":"TOKEN"}}),
            ] {
                let global = serde_json::from_value(
                    json!({"registries":{"hosts":{"registry.example":auth}}}),
                )
                .unwrap();
                let layers = if managed {
                    BackendConfig::new(Default::default(), global)
                } else {
                    BackendConfig::new(global, Default::default())
                };
                let settings = layers
                    .registry_layers("registry.example")
                    .options(RegistrySettingsPatch::from_options(
                        RegistryOptions::default(),
                    ))
                    .build()
                    .into_config();
                assert_eq!(
                    matches!(settings.auth, AuthSource::Configured),
                    managed && auth.get("auth").is_some()
                );
            }
            for insecure in [None, Some(false), Some(true)] {
                let mut host = json!({});
                if let Some(value) = insecure {
                    host["insecure"] = json!(value);
                }
                let global = serde_json::from_value(
                    json!({"registries":{"hosts":{"registry.example":host}}}),
                )
                .unwrap();
                let layers = if managed {
                    BackendConfig::new(Default::default(), global)
                } else {
                    BackendConfig::new(global, Default::default())
                };
                let settings = layers
                    .registry_layers("registry.example")
                    .options(RegistrySettingsPatch::from_options(RegistryOptions {
                        insecure: true,
                        ..Default::default()
                    }))
                    .build()
                    .into_config();
                assert_eq!(
                    settings.insecure,
                    if managed {
                        insecure.unwrap_or(true)
                    } else {
                        true
                    }
                );
            }
            for ca in [
                json!({}),
                json!({"ca_certs":null}),
                json!({"ca_certs":"/host/ca.pem"}),
            ] {
                let global = serde_json::from_value(json!({"registries":ca})).unwrap();
                let layers = if managed {
                    BackendConfig::new(Default::default(), global)
                } else {
                    BackendConfig::new(global, Default::default())
                };
                let settings = layers
                    .registry_layers("registry.example")
                    .options(RegistrySettingsPatch::from_options(RegistryOptions {
                        ca_certs: vec![b"request".to_vec()],
                        ..Default::default()
                    }))
                    .build()
                    .into_config();
                let file = ca.get("ca_certs").is_some_and(|path| !path.is_null());
                let request = !managed || ca.get("ca_certs").is_none();
                assert_eq!(
                    settings.ca_certs.len(),
                    usize::from(file) + usize::from(request)
                );
                if file {
                    assert!(
                        matches!(&settings.ca_certs[0], Certificate::File(path) if path == Path::new("/host/ca.pem"))
                    );
                }
                if request {
                    assert!(
                        matches!(settings.ca_certs.last().unwrap(), Certificate::Pem(bytes) if bytes == b"request")
                    );
                }
            }
        }
    }

    /// Helper to build a `RegistriesConfig` from a list of `(hostname, RegistryEntry)` pairs.
    fn registries(entries: Vec<(&str, RegistryEntry)>) -> RegistriesConfig {
        RegistriesConfig {
            hosts: entries
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn test_deserialize_registry_keyring_store() {
        let json = r#"{
            "registries": {
                "hosts": {
                    "ghcr.io": {
                        "auth": {
                            "username": "octocat",
                            "store": "keyring"
                        }
                    }
                }
            }
        }"#;

        let cfg: GlobalConfig = serde_json::from_str(json).unwrap();
        let entry = cfg
            .registries
            .hosts
            .get("ghcr.io")
            .unwrap()
            .auth
            .as_ref()
            .unwrap();
        assert_eq!(entry.username, "octocat");
        assert_eq!(entry.store, Some(RegistryCredentialStore::Keyring));
        assert!(entry.password_env.is_none());
        assert!(entry.secret_name.is_none());
    }

    #[test]
    fn test_save_and_read_persisted_config_roundtrip() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("config.json");

        let cfg = GlobalConfig {
            registries: registries(vec![(
                "ghcr.io",
                RegistryEntry {
                    auth: Some(RegistryAuthEntry {
                        username: "octocat".to_string(),
                        store: Some(RegistryCredentialStore::Keyring),
                        password_env: None,
                        secret_name: None,
                    }),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        };

        let content = serde_json::to_string_pretty(&cfg).unwrap();
        std::fs::write(&path, content).unwrap();

        let loaded = super::GlobalConfigPatch::load_from(&path).unwrap();
        let entry = loaded
            .registries
            .get_hosts()
            .unwrap()
            .get("ghcr.io")
            .unwrap()
            .auth
            .as_ref()
            .unwrap();
        let entry = entry.as_ref().unwrap();
        assert_eq!(entry.username, "octocat");
        assert_eq!(entry.store, Some(RegistryCredentialStore::Keyring));
    }

    #[test]
    fn test_resolve_configured_registry_auth_reads_secret_file() {
        let temp = tempfile::tempdir().unwrap();
        let secret_dir = temp.path().join("registries");
        std::fs::create_dir_all(&secret_dir).unwrap();
        let secret_file = secret_dir.join("ghcr-token");
        fs::write(&secret_file, "secret-token\n").unwrap();
        #[cfg(unix)]
        fs::set_permissions(&secret_file, fs::Permissions::from_mode(0o600)).unwrap();

        let cfg = GlobalConfig {
            home: Some(temp.path().to_path_buf()),
            paths: PathsConfig {
                secrets: Some(temp.path().to_path_buf()),
                ..Default::default()
            },
            registries: registries(vec![(
                "ghcr.io",
                RegistryEntry {
                    auth: Some(RegistryAuthEntry {
                        username: "user".to_string(),
                        store: None,
                        password_env: None,
                        secret_name: Some("ghcr-token".to_string()),
                    }),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        };

        let auth = cfg.resolve_configured_registry_auth("ghcr.io").unwrap();
        match auth {
            Some(RegistryAuth::Basic { username, password }) => {
                assert_eq!(username, "user");
                assert_eq!(password, "secret-token");
            }
            other => panic!("expected basic auth, got {other:?}"),
        }
    }

    #[test]
    fn test_resolve_configured_registry_auth_rejects_multiple_sources() {
        let keyring = Some(RegistryCredentialStore::Keyring);
        for (store, password_env, secret_name) in [
            (keyring, Some("GHCR_TOKEN"), None),
            (keyring, None, Some("ghcr-token")),
            (None, Some("GHCR_TOKEN"), Some("ghcr-token")),
            (keyring, Some("GHCR_TOKEN"), Some("ghcr-token")),
        ] {
            let cfg = GlobalConfig {
                registries: registries(vec![(
                    "ghcr.io",
                    RegistryEntry {
                        auth: Some(RegistryAuthEntry {
                            username: "user".to_string(),
                            store,
                            password_env: password_env.map(str::to_owned),
                            secret_name: secret_name.map(str::to_owned),
                        }),
                        ..Default::default()
                    },
                )]),
                ..Default::default()
            };

            let error = cfg.resolve_configured_registry_auth("ghcr.io").unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("entry defines multiple credential sources")
            );
        }
    }

    #[cfg(not(all(
        feature = "keyring",
        any(target_os = "linux", target_os = "macos", target_os = "windows")
    )))]
    #[test]
    fn test_resolve_configured_registry_auth_reports_disabled_keyring() {
        let cfg = GlobalConfig {
            registries: registries(vec![(
                "ghcr.io",
                RegistryEntry {
                    auth: Some(RegistryAuthEntry {
                        username: "user".to_string(),
                        store: Some(RegistryCredentialStore::Keyring),
                        password_env: None,
                        secret_name: None,
                    }),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        };

        let error = cfg.resolve_configured_registry_auth("ghcr.io").unwrap_err();
        assert!(matches!(error, MicrosandboxError::InvalidConfig(_)));
        assert!(
            error
                .to_string()
                .contains("secure OS credential storage is disabled")
                || error
                    .to_string()
                    .contains("secure OS credential storage is not supported")
        );
    }

    #[test]
    fn test_resolve_registry_auth_with_lookup_prefers_exact_hostname() {
        let auth = resolve_registry_auth_with_lookup("ghcr.io", |server| match server {
            "ghcr.io" => Ok(DockerCredential::UsernamePassword(
                "user".to_string(),
                "token".to_string(),
            )),
            other => panic!("unexpected server lookup: {other}"),
        });

        match auth {
            Some(RegistryAuth::Basic { username, password }) => {
                assert_eq!(username, "user");
                assert_eq!(password, "token");
            }
            other => panic!("expected basic auth, got {other:?}"),
        }
    }

    #[test]
    fn test_resolve_registry_auth_with_lookup_skips_empty_credentials() {
        let auth = resolve_registry_auth_with_lookup("ghcr.io", |_| {
            Ok(DockerCredential::UsernamePassword(
                String::new(),
                String::new(),
            ))
        });

        assert!(auth.is_none());
    }

    #[test]
    fn test_resolve_registry_auth_with_lookup_tries_docker_hub_aliases() {
        let auth = resolve_registry_auth_with_lookup("docker.io", |server| match server {
            "docker.io" => Ok(DockerCredential::UsernamePassword(
                String::new(),
                String::new(),
            )),
            "https://index.docker.io/v1/" => Ok(DockerCredential::UsernamePassword(
                "docker-user".to_string(),
                "docker-pass".to_string(),
            )),
            _ => Err(CredentialRetrievalError::NoCredentialConfigured),
        });

        match auth {
            Some(RegistryAuth::Basic { username, password }) => {
                assert_eq!(username, "docker-user");
                assert_eq!(password, "docker-pass");
            }
            other => panic!("expected basic auth, got {other:?}"),
        }
    }

    #[test]
    fn test_resolve_registry_auth_with_lookup_skips_identity_tokens() {
        let mut responses = VecDeque::from([
            Ok(DockerCredential::IdentityToken(
                "identity-token".to_string(),
            )),
            Ok(DockerCredential::UsernamePassword(
                "fallback-user".to_string(),
                "fallback-pass".to_string(),
            )),
        ]);

        let auth = resolve_registry_auth_with_lookup("ghcr.io", |_server| {
            responses
                .pop_front()
                .unwrap_or(Err(CredentialRetrievalError::NoCredentialConfigured))
        });

        match auth {
            Some(RegistryAuth::Basic { username, password }) => {
                assert_eq!(username, "fallback-user");
                assert_eq!(password, "fallback-pass");
            }
            other => panic!("expected basic auth, got {other:?}"),
        }
    }

    #[test]
    fn test_deserialize_registry_insecure() {
        let json = r#"{
            "registries": {
                "hosts": {
                    "localhost:5050": { "insecure": true }
                }
            }
        }"#;

        let cfg: GlobalConfig = serde_json::from_str(json).unwrap();
        let entry = cfg.registries.hosts.get("localhost:5050").unwrap();
        assert!(entry.insecure);
        assert!(entry.auth.is_none());
    }

    #[test]
    fn test_deserialize_registry_ca_certs_global() {
        let json = r#"{
            "registries": {
                "ca_certs": "/path/to/ca.pem"
            }
        }"#;

        let cfg: GlobalConfig = serde_json::from_str(json).unwrap();
        assert_eq!(
            cfg.registries.ca_certs,
            Some(PathBuf::from("/path/to/ca.pem"))
        );
    }

    #[test]
    fn test_deserialize_registry_full_entry() {
        let json = r#"{
            "registries": {
                "ca_certs": "/path/to/ca.pem",
                "hosts": {
                    "localhost:5050": {
                        "insecure": true,
                        "auth": {
                            "username": "user",
                            "password_env": "TOKEN"
                        }
                    }
                }
            }
        }"#;

        let cfg: GlobalConfig = serde_json::from_str(json).unwrap();
        assert_eq!(
            cfg.registries.ca_certs,
            Some(PathBuf::from("/path/to/ca.pem"))
        );
        let entry = cfg.registries.hosts.get("localhost:5050").unwrap();
        assert!(entry.insecure);
        let auth = entry.auth.as_ref().unwrap();
        assert_eq!(auth.username, "user");
        assert_eq!(auth.password_env, Some("TOKEN".to_string()));
    }

    #[test]
    fn test_deserialize_empty_registries() {
        let json = r#"{"registries": {}}"#;
        let cfg: GlobalConfig = serde_json::from_str(json).unwrap();
        assert!(cfg.registries.hosts.is_empty());
        assert!(cfg.registries.ca_certs.is_none());
    }

    #[tokio::test]
    async fn test_resolve_ca_certs_from_file() {
        let temp = tempfile::tempdir().unwrap();
        let pem_path = temp.path().join("ca.pem");
        let pem_data = b"-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----\n";
        std::fs::write(&pem_path, pem_data).unwrap();

        let cfg = GlobalConfig {
            registries: RegistriesConfig {
                ca_certs: Some(pem_path),
                ..Default::default()
            },
            ..Default::default()
        };

        let certs = cfg.resolve_ca_certs().await.unwrap();
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0], pem_data);
    }

    #[tokio::test]
    async fn test_resolve_ca_certs_missing_file_errors() {
        let cfg = GlobalConfig {
            registries: RegistriesConfig {
                ca_certs: Some(PathBuf::from("/nonexistent/ca.pem")),
                ..Default::default()
            },
            ..Default::default()
        };

        let err = cfg.resolve_ca_certs().await.unwrap_err();
        assert!(err.to_string().contains("failed to read CA certs"));
    }

    #[tokio::test]
    async fn test_resolve_ca_certs_none_returns_empty() {
        let cfg = GlobalConfig::default();
        let certs = cfg.resolve_ca_certs().await.unwrap();
        assert!(certs.is_empty());
    }

    #[test]
    fn test_insecure_registries() {
        let cfg = GlobalConfig {
            registries: registries(vec![
                (
                    "localhost:5050",
                    RegistryEntry {
                        insecure: true,
                        ..Default::default()
                    },
                ),
                (
                    "ghcr.io",
                    RegistryEntry {
                        ..Default::default()
                    },
                ),
            ]),
            ..Default::default()
        };

        let insecure = cfg.insecure_registries();
        assert_eq!(insecure, vec!["localhost:5050"]);
    }

    #[tokio::test]
    async fn registry_secret_name_rejects_traversal_symlinks_oversized_and_permissive_files() {
        let dir = tempfile::tempdir().unwrap();
        let registries_dir = dir.path().join("registries");
        fs::create_dir(&registries_dir).unwrap();
        let outside = dir.path().join("outside-secret");
        fs::write(&outside, b"outside-token").unwrap();

        let make_cfg = |secret_name: &str| {
            let managed = serde_json::from_value(serde_json::json!({
                "paths": {"secrets": dir.path()},
                "registries": {"hosts": {"registry.example": {
                    "auth": {"username": "admin", "secret_name": secret_name}
                }}}
            }))
            .unwrap();
            let layers = BackendConfig::new(Default::default(), managed);
            let settings = layers
                .registry_layers("registry.example")
                .build()
                .into_config();
            (layers, settings)
        };

        // Path traversal, nested paths, absolute paths, and Windows NTFS stream syntax are rejected.
        for bad in [
            "../outside-secret",
            "/etc/passwd",
            "sub/token",
            "token:backup",
            ".",
            "..",
            "",
        ] {
            let (layers, settings) = make_cfg(bad);
            let err = settings
                .resolve("registry.example", layers.resolved_config())
                .await
                .err()
                .expect("invalid secret_name must fail")
                .to_string();
            assert!(
                err.contains("single filename"),
                "expected single filename error for {bad:?}, got: {err}"
            );
        }

        // Oversized secret files are rejected.
        let oversized = registries_dir.join("too-big");
        fs::write(&oversized, vec![b'a'; super::MAX_REGISTRY_SECRET_BYTES + 1]).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&oversized, fs::Permissions::from_mode(0o600)).unwrap();
        let (layers, settings) = make_cfg("too-big");
        let err = settings
            .resolve("registry.example", layers.resolved_config())
            .await
            .err()
            .expect("oversized secret file must fail")
            .to_string();
        assert!(err.contains("exceeds"), "{err}");

        #[cfg(unix)]
        {
            // Symlinks inside registries/ are rejected.
            symlink(&outside, registries_dir.join("linked")).unwrap();
            let (layers, settings) = make_cfg("linked");
            assert!(
                settings
                    .resolve("registry.example", layers.resolved_config())
                    .await
                    .is_err()
            );

            // Group/world-readable secret files are rejected with actionable chmod guidance.
            let permissive = registries_dir.join("permissive");
            fs::write(&permissive, b"token-value").unwrap();
            fs::set_permissions(&permissive, fs::Permissions::from_mode(0o644)).unwrap();
            let (layers, settings) = make_cfg("permissive");
            let err = settings
                .resolve("registry.example", layers.resolved_config())
                .await
                .err()
                .expect("permissive secret file must fail")
                .to_string();
            assert!(err.contains("chmod 600"), "{err}");
        }
    }

    fn location(registry: &str, repository_prefix: &str, insecure: bool) -> MirrorLocation {
        MirrorLocation {
            registry: registry.into(),
            repository_prefix: repository_prefix.into(),
            insecure,
        }
    }

    #[test]
    fn mirror_location_splits_scheme_host_and_path() {
        let cases = [
            (
                "https://harbor.example.com/dockerhub-proxy",
                location("harbor.example.com", "dockerhub-proxy", false),
            ),
            (
                "harbor.example.com/team/hub/",
                location("harbor.example.com", "team/hub", false),
            ),
            (
                "http://localhost:5050",
                location("localhost:5050", "", true),
            ),
            ("mirror.example", location("mirror.example", "", false)),
        ];

        for (configured, expected) in cases {
            let parsed = MirrorLocation::parse("docker.io", configured).unwrap();

            assert_eq!(parsed, expected, "{configured}");
        }
    }

    #[test]
    fn mirror_location_rejects_malformed_entries() {
        let cases = [
            ("ftp://mirror.example", "unsupported scheme `ftp`"),
            ("https://", "missing registry host"),
            ("https://user@mirror.example", "registry host must be"),
            ("mirror.example/Proxy", "path must be lowercase"),
            ("mirror.example/a//b", "path must be lowercase"),
            ("mirror.example/proxy?x=1", "path must be lowercase"),
        ];

        for (configured, expected) in cases {
            let error = MirrorLocation::parse("docker.io", configured)
                .unwrap_err()
                .to_string();

            assert!(error.contains(expected), "{configured}: {error}");
            assert!(error.contains("for docker.io"), "{configured}: {error}");
        }
    }

    #[test]
    fn mirror_lookup_matches_docker_hub_aliases_only_for_docker_hub() {
        let config: GlobalConfig = serde_json::from_str(
            r#"{"registries":{"mirrors":{
            "registry-1.docker.io":["https://harbor.example.com/dockerhub-proxy"],
            "ghcr.io":["http://localhost:5050/ghcr", "second.example"]
        }}}"#,
        )
        .unwrap();

        let docker_hub = config.registry_mirror_locations("docker.io").unwrap();
        let ghcr = config.registry_mirror_locations("ghcr.io").unwrap();
        let unrelated = config.registry_mirror_locations("quay.io").unwrap();

        assert_eq!(
            docker_hub,
            [location("harbor.example.com", "dockerhub-proxy", false)]
        );
        assert_eq!(
            ghcr,
            [
                location("localhost:5050", "ghcr", true),
                location("second.example", "", false)
            ]
        );
        assert!(unrelated.is_empty());
    }

    #[test]
    fn mirror_lookup_reports_malformed_entry_only_for_its_registry() {
        let config: GlobalConfig = serde_json::from_str(
            r#"{"registries":{"mirrors":{"ghcr.io":["ftp://mirror.example"]}}}"#,
        )
        .unwrap();

        let unaffected = config.registry_mirror_locations("docker.io").unwrap();
        let error = config.registry_mirror_locations("ghcr.io").unwrap_err();

        assert!(unaffected.is_empty());
        assert!(matches!(error, MicrosandboxError::InvalidConfig(_)));
    }

    #[test]
    fn managed_mirrors_replace_user_mirrors_across_docker_hub_aliases() {
        let user = r#"{"registries":{"mirrors":{"docker.io":["https://user-mirror.example"]}}}"#;
        let replaced = BackendConfig::new(
            serde_json::from_str(user).unwrap(),
            serde_json::from_str(
                r#"{"registries":{"mirrors":{
                "registry-1.docker.io":["https://corp-mirror.example/hub"]
            }}}"#,
            )
            .unwrap(),
        );
        let cleared = BackendConfig::new(
            serde_json::from_str(user).unwrap(),
            serde_json::from_str(r#"{"registries":{"mirrors":{"index.docker.io":[]}}}"#).unwrap(),
        );

        let replaced_mirrors = replaced.registry_mirrors("docker.io").unwrap();
        let cleared_mirrors = cleared.registry_mirrors("docker.io").unwrap();

        assert_eq!(replaced_mirrors.len(), 1);
        assert_eq!(replaced_mirrors[0].registry, "corp-mirror.example");
        assert_eq!(replaced_mirrors[0].repository_prefix, "hub");
        assert!(cleared_mirrors.is_empty());
    }

    #[test]
    fn managed_tls_requirement_overrides_an_http_mirror_location() {
        let user = r#"{"registries":{"mirrors":{
            "docker.io":["http://harbor.example/hub", "http://other.example"]
        }}}"#;
        let managed = r#"{"registries":{"hosts":{"harbor.example":{"insecure":false}}}}"#;
        let layers = BackendConfig::new(
            serde_json::from_str(user).unwrap(),
            serde_json::from_str(managed).unwrap(),
        );

        let mirrors = layers.registry_mirrors("docker.io").unwrap();
        let config = RegistryConfig {
            auth: RegistryAuth::Anonymous,
            ca_certs: Vec::new(),
            insecure_registries: Vec::new(),
            mirrors: Vec::new(),
        }
        .with_mirrors(mirrors);

        assert!(!config.mirrors[0].insecure);
        assert!(config.mirrors[1].insecure);
        assert_eq!(config.insecure_registries, ["other.example"]);
    }

    #[tokio::test]
    async fn managed_mirrors_replace_user_mirrors_and_use_the_mirror_hosts_auth() {
        // `PATH` is always set, which keeps the configured credential lookup hermetic.
        let user = serde_json::from_str(
            r#"{"registries":{"mirrors":{
            "docker.io":["https://user-mirror.example"],
            "ghcr.io":["https://user-ghcr.example"]
        }}}"#,
        )
        .unwrap();
        let managed = serde_json::from_str(
            r#"{"registries":{
            "hosts":{"corp-mirror.example:8080":{
                "auth":{"username":"robot","password_env":"PATH"}
            }},
            "mirrors":{"docker.io":["http://corp-mirror.example:8080/hub"]}
        }}"#,
        )
        .unwrap();
        let layers = BackendConfig::new(user, managed);

        let mirrors = layers.registry_mirrors("docker.io").unwrap();
        let kept_user_mirrors = layers
            .resolved_config()
            .registry_mirror_locations("ghcr.io")
            .unwrap();
        let config = RegistryConfig {
            auth: RegistryAuth::Anonymous,
            ca_certs: Vec::new(),
            insecure_registries: Vec::new(),
            mirrors: Vec::new(),
        }
        .with_mirrors(mirrors);

        assert_eq!(config.mirrors.len(), 1);
        let mirror = &config.mirrors[0];
        assert_eq!(mirror.upstream, "docker.io");
        assert_eq!(mirror.registry, "corp-mirror.example:8080");
        assert_eq!(mirror.repository_prefix, "hub");
        assert!(
            matches!(&mirror.auth, RegistryAuth::Basic { username, .. } if username == "robot")
        );
        assert_eq!(config.insecure_registries, ["corp-mirror.example:8080"]);
        assert_eq!(
            kept_user_mirrors,
            [location("user-ghcr.example", "", false)]
        );
    }
}
