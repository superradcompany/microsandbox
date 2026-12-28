//! Strict sparse configuration loading for single-sandbox commands.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine;
#[cfg(feature = "net")]
use microsandbox::HostSecretStore;
use microsandbox::logs::EventRecordingSelector;
use microsandbox::sandbox::{
    DiskImageFormat, EnvVar, GuestClockPolicy, HandoffInit, HostPermissions, ImageBuilder,
    IntoImage, MountBuilder, Patch, PullPolicy, Rlimit, RlimitResource, RootfsSource,
    SandboxBuilder, SandboxPolicyPatch, SandboxResourcesPatch, SandboxRuntimeOptionsPatch,
    SandboxSpecPatch, SecurityProfile, StatVirtualization, VolumeMount, VsockSpecPatch,
};
#[cfg(feature = "net")]
use microsandbox::sandbox::{
    DnsConfigPatch, HttpConfigPatch, NetworkPolicy, NetworkProfile, NetworkSpecPatch,
    SecretsConfigPatch, TlsConfigPatch,
};
use microsandbox::{SandboxConfig, SandboxConfigPatch, VolumeKind};
use microsandbox_image::RegistryAuth;
use microsandbox_types::HttpDenyResponseFormat;
use microsandbox_types_macros::ConfigPatch;
use serde::de::{self, DeserializeOwned, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use serde_saphyr::granit_parser::{Event, Parser};
use serde_saphyr::{DuplicateKeyPolicy, MergeKeyPolicy, Options};

use crate::commands::common::{
    SandboxConfigKind, SandboxConfigSources, SandboxOpts, materialize_bind_mount,
    parse_duration_secs, parse_vsock_route, validate_shell,
};
use crate::{commands::common, ui};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const MAX_CONFIG_BYTES: usize = 16 * 1024 * 1024;
const ENV_SENTINEL_KEY: &str = "$msb_env";
#[cfg(feature = "net")]
const HTTP_PROXY_SCHEME_PREFIX: &str = "http://";

//--------------------------------------------------------------------------------------------------
// Types: Public Resolution
//--------------------------------------------------------------------------------------------------

/// A merged sparse single-sandbox configuration ready to lower into the SDK builder.
pub struct ResolvedSandboxConfig {
    #[cfg(test)]
    input: SandboxConfigInput,
    config_patch: SandboxSpecPatch,
    record_events: Option<Vec<EventRecordingSelector>>,
    explicit_max_cpus: Option<u8>,
    explicit_max_memory_mib: Option<u32>,
    config_scripts: BTreeMap<String, String>,
    image: Option<ResolvedImage>,
    registry_auth: Option<RegistryAuth>,
    loaded: bool,
}

impl std::fmt::Debug for ResolvedSandboxConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ResolvedSandboxConfig")
            .field("loaded", &self.loaded)
            .field("image", &self.image)
            .field(
                "registry_auth",
                &self.registry_auth.as_ref().map(|_| "<redacted>"),
            )
            .finish_non_exhaustive()
    }
}

/// The final rootfs source selected after file and positional precedence is resolved.
#[derive(Debug, Clone)]
pub enum ResolvedImage {
    /// A normal image spelling accepted by the SDK.
    Image(String),
    /// An explicit OCI image with an optional writable-upper size.
    Oci {
        /// OCI image reference.
        reference: String,
        /// Optional managed writable-upper size.
        upper_size: Option<String>,
    },
    /// A host disk image rootfs.
    Disk {
        /// Absolute host path to the disk image.
        path: PathBuf,
        /// Optional inner filesystem type.
        fstype: Option<String>,
    },
    /// A host directory rootfs.
    Bind(PathBuf),
    /// A saved sandbox snapshot.
    Snapshot(String),
}

enum ConfigResolution {
    Launch { replace_file_vsock: bool },
    Reuse,
    Check,
}

//--------------------------------------------------------------------------------------------------
// Types: Sparse Schema
//--------------------------------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize, ConfigPatch)]
#[serde(default, deny_unknown_fields)]
struct SandboxConfigInput {
    image: Option<ImageInput>,
    pull_policy: Option<PullPolicyInput>,
    registry: Option<RegistryInput>,
    cpus: Option<u8>,
    max_cpus: Option<u8>,
    memory: Option<String>,
    max_memory: Option<String>,
    max_duration: Option<String>,
    idle_timeout: Option<String>,
    rlimits: Option<Vec<RlimitInput>>,
    workdir: Option<String>,
    shell: Option<String>,
    user: Option<String>,
    hostname: Option<String>,
    guest_clock: Option<GuestClockPolicy>,
    #[config_patch(nested)]
    events: Option<SandboxEventInput>,
    security: Option<SecurityInput>,
    entrypoint: Option<Vec<String>>,
    cmd: Option<Vec<String>>,
    #[config_patch(merge)]
    env: Option<BTreeMap<String, String>>,
    #[config_patch(merge)]
    labels: Option<BTreeMap<String, String>>,
    #[config_patch(nested)]
    init: Option<InitInput>,
    mounts: Option<Vec<MountInput>>,
    patch_files: Option<Vec<PathBuf>>,
    patches: Option<Vec<PatchInput>>,
    #[config_patch(merge_with = merge_network)]
    network: Option<NetworkInput>,
    #[config_patch(merge_with = merge_secrets)]
    secrets: Option<BTreeMap<String, SecretInput>>,
    secret_violation_action: Option<microsandbox_types::SecretViolationAction>,
    #[config_patch(merge)]
    scripts: Option<BTreeMap<String, String>>,
    ports: Option<Vec<String>>,
    vsock: Option<VsockInput>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(transparent)]
struct VsockInput {
    routes: Vec<String>,
    #[serde(skip)]
    base: PathBuf,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ResourceConfigInput {
    cpus: Option<u8>,
    max_cpus: Option<u8>,
    memory: Option<String>,
    max_memory: Option<String>,
    max_duration: Option<String>,
    idle_timeout: Option<String>,
    rlimits: Option<Vec<RlimitInput>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RuntimeConfigInput {
    workdir: Option<String>,
    shell: Option<String>,
    user: Option<String>,
    hostname: Option<String>,
    guest_clock: Option<GuestClockPolicy>,
    events: Option<SandboxEventInput>,
    security: Option<SecurityInput>,
    entrypoint: Option<Vec<String>>,
    cmd: Option<Vec<String>>,
    env: Option<BTreeMap<String, String>>,
    labels: Option<BTreeMap<String, String>>,
    init: Option<InitInput>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FilesystemConfigInput {
    mounts: Option<Vec<MountInput>>,
    patch_files: Option<Vec<PathBuf>>,
    patches: Option<Vec<PatchInput>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum ImageInput {
    String(String),
    Object(ImageObject),
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ImageObject {
    oci: Option<String>,
    snapshot: Option<String>,
    disk: Option<PathBuf>,
    bind: Option<PathBuf>,
    layer: Option<Value>,
    upper_size: Option<String>,
    fstype: Option<String>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum PullPolicyInput {
    Missing,
    Always,
    Never,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RegistryInput {
    username: Option<String>,
    password_env: Option<String>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum SecurityInput {
    Default,
    Restricted,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RlimitInput {
    resource: String,
    soft: u64,
    hard: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize, ConfigPatch)]
#[serde(default, deny_unknown_fields)]
struct InitInput {
    cmd: Option<String>,
    args: Option<Vec<String>>,
    #[config_patch(merge)]
    env: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Clone, Default, Deserialize, ConfigPatch)]
#[serde(default, deny_unknown_fields)]
struct SandboxEventInput {
    record: Option<Vec<EventRecordingSelector>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum MountInput {
    String(String),
    Object(MountObject),
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct MountObject {
    bind: Option<PathBuf>,
    named: Option<String>,
    tmpfs: Option<TmpfsInput>,
    disk: Option<PathBuf>,
    target: Option<String>,
    create: Option<NamedCreateInput>,
    kind: Option<VolumeKindInput>,
    size: Option<String>,
    quota: Option<String>,
    format: Option<DiskFormatInput>,
    fstype: Option<String>,
    readonly: Option<bool>,
    noexec: Option<bool>,
    nosuid: Option<bool>,
    nodev: Option<bool>,
    stat_virtualization: Option<StatVirtualizationInput>,
    host_permissions: Option<HostPermissionsInput>,
    uid: Option<u32>,
    gid: Option<u32>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct TmpfsInput {
    size: Option<String>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum NamedCreateInput {
    Existing,
    Create,
    EnsureExists,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum VolumeKindInput {
    Dir,
    Disk,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum DiskFormatInput {
    Qcow2,
    Raw,
    Vmdk,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum StatVirtualizationInput {
    Strict,
    Relaxed,
    Off,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum HostPermissionsInput {
    Private,
    Mirror,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PatchInput {
    Text(TextPatchInput),
    File(FilePatchInput),
    CopyFile(CopyFilePatchInput),
    CopyDir(CopyDirPatchInput),
    Symlink(SymlinkPatchInput),
    Mkdir(MkdirPatchInput),
    Remove(RemovePatchInput),
    Append(AppendPatchInput),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct TextPatchInput {
    path: String,
    content: String,
    mode: Option<String>,
    #[serde(default)]
    replace: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct FilePatchInput {
    path: String,
    content_base64: String,
    mode: Option<String>,
    #[serde(default)]
    replace: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct CopyFilePatchInput {
    src: PathBuf,
    dst: String,
    mode: Option<String>,
    #[serde(default)]
    replace: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct CopyDirPatchInput {
    src: PathBuf,
    dst: String,
    #[serde(default)]
    replace: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SymlinkPatchInput {
    target: String,
    link: String,
    #[serde(default)]
    replace: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct MkdirPatchInput {
    path: String,
    mode: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RemovePatchInput {
    path: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AppendPatchInput {
    path: String,
    content: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum NetworkInput {
    Preset(NetworkPreset),
    Object(Box<NetworkConfigInput>),
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum NetworkPreset {
    None,
    Public,
    Open,
}

#[derive(Debug, Clone, Default, Deserialize, ConfigPatch)]
#[serde(default, deny_unknown_fields)]
struct NetworkConfigInput {
    policy: Option<NetworkPreset>,
    allow: Option<Vec<String>>,
    deny: Option<Vec<String>>,
    ports: Option<Vec<String>>,
    #[config_patch(nested)]
    dns: Option<DnsInput>,
    #[config_patch(nested)]
    tls: Option<TlsInput>,
    strict: Option<bool>,
    trust_host_cas: Option<bool>,
    // Endpoint and authentication replace together. Do not add nested patch merging:
    // a higher-priority endpoint must never inherit credentials for the old proxy.
    proxy: Option<ProxyInput>,
    #[serde(alias = "max_connections")]
    max_tcp_connections: Option<usize>,
    max_udp_connections: Option<usize>,
    tcp_accept_queue_size: Option<u32>,
    max_inbound_tcp_connections: Option<usize>,
    #[config_patch(nested)]
    http: Option<HttpInput>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
// Still parse the strict file shape without `net`; materialization reports unsupported.
#[cfg_attr(not(feature = "net"), allow(dead_code))]
enum ProxyInput {
    Url(String),
    Object(ProxyObjectInput),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(not(feature = "net"), allow(dead_code))]
struct ProxyObjectInput {
    url: String,
    user_id: Option<String>,
    username: Option<String>,
    password_env: Option<String>,
    password_store: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, ConfigPatch)]
#[serde(default, deny_unknown_fields)]
struct HttpInput {
    deny_response: Option<bool>,
    deny_response_format: Option<HttpDenyResponseFormat>,
    deny_message: Option<String>,
    network_deny_message: Option<String>,
    secret_deny_message: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, ConfigPatch)]
#[serde(default, deny_unknown_fields)]
struct DnsInput {
    rebind_protection: Option<bool>,
    nameservers: Option<Vec<String>>,
    query_timeout: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, ConfigPatch)]
#[serde(default, deny_unknown_fields)]
struct TlsInput {
    enabled: Option<bool>,
    intercepted_ports: Option<Vec<u16>>,
    bypass: Option<Vec<String>>,
    verify_upstream: Option<bool>,
    block_quic: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize, ConfigPatch)]
#[serde(default, deny_unknown_fields)]
struct SecretInput {
    value: Option<SecretValueInput>,
    placeholder: Option<String>,
    allow: Option<Vec<String>>,
    #[config_patch(nested)]
    substitution: Option<SecretSubstitutionInput>,
    passthrough: Option<Vec<String>>,
    violation_action: Option<microsandbox_types::SecretViolationAction>,
    require_tls_identity: Option<bool>,
}

#[derive(Debug, Clone)]
#[cfg_attr(not(feature = "net"), allow(dead_code))]
enum SecretValueInput {
    Literal(String),
    Object(SecretValueObject),
}

#[derive(Debug, Clone)]
#[cfg_attr(not(feature = "net"), allow(dead_code))]
enum SecretValueObject {
    Env(String),
    Store(String),
    Literal(String),
    Template(String),
}

#[derive(Debug, Clone, Default, Deserialize, ConfigPatch)]
#[serde(default, deny_unknown_fields)]
struct SecretSubstitutionInput {
    headers: Option<bool>,
    header_fields: Option<Vec<String>>,
    query: Option<bool>,
    body: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchFileInput {
    patches: Vec<PatchInput>,
}

//--------------------------------------------------------------------------------------------------
// Methods: Normalization
//--------------------------------------------------------------------------------------------------

impl SandboxConfigInput {
    fn normalize(&mut self) {
        if let Some(ports) = self.ports.take() {
            let network = self
                .network
                .get_or_insert_with(|| NetworkInput::Object(Box::default()));
            network.object_mut().ports = Some(match network.object_mut().ports.take() {
                Some(mut nested) => {
                    nested.extend(ports);
                    nested
                }
                None => ports,
            });
        }
    }
}

impl NetworkInput {
    fn into_object(self) -> NetworkConfigInput {
        match self {
            Self::Preset(policy) => NetworkConfigInput {
                policy: Some(policy),
                ..NetworkConfigInput::default()
            },
            Self::Object(input) => *input,
        }
    }

    fn object_mut(&mut self) -> &mut NetworkConfigInput {
        if let Self::Preset(policy) = self {
            *self = Self::Object(Box::new(NetworkConfigInput {
                policy: Some(*policy),
                ..NetworkConfigInput::default()
            }));
        }
        let Self::Object(input) = self else {
            unreachable!("preset was normalized to an object")
        };
        input
    }
}

//--------------------------------------------------------------------------------------------------
// Methods: Public Resolution
//--------------------------------------------------------------------------------------------------

impl ResolvedSandboxConfig {
    /// Whether any root or scoped configuration file participated in resolution.
    pub fn loaded(&self) -> bool {
        self.loaded
    }

    /// Resolve explicit registry credentials for install-time pre-pulling.
    pub fn registry_auth(&self) -> anyhow::Result<Option<RegistryAuth>> {
        Ok(self.registry_auth.clone())
    }

    /// Configured snapshot spelling before explicit CLI source precedence.
    pub fn snapshot_source(&self) -> Option<&str> {
        match &self.image {
            Some(ResolvedImage::Snapshot(source)) => Some(source),
            _ => None,
        }
    }

    /// Resolve the final image after positional arguments override file fields.
    pub fn image(
        &self,
        positional_image: Option<&str>,
        positional_snapshot: Option<&str>,
    ) -> anyhow::Result<ResolvedImage> {
        if let Some(snapshot) = positional_snapshot {
            return Ok(ResolvedImage::Snapshot(snapshot.to_string()));
        }
        if let Some(image) = positional_image {
            return Ok(ResolvedImage::Image(image.to_string()));
        }

        self.image.clone().ok_or_else(|| {
            anyhow::anyhow!(
                "missing required sandbox field `image`; provide an image argument or set `image` in a file passed with --file"
            )
        })
    }

    /// Apply the typed sparse patch to an SDK builder.
    pub fn apply(&self, builder: SandboxBuilder) -> anyhow::Result<SandboxBuilder> {
        let builder = match &self.image {
            Some(image) => image.apply(builder)?,
            None => builder,
        };
        let mut builder = builder
            .overlay(SandboxConfigPatch::new().spec(self.config_patch.clone()))
            .config_scripts(self.config_scripts.clone());
        if let Some(selectors) = &self.record_events {
            builder = builder.record_event_filters(selectors.iter().cloned());
        }
        if let Some(auth) = self.registry_auth.clone() {
            builder = builder.registry(|registry| registry.auth(auth));
        }
        Ok(builder)
    }

    /// Apply flags over this file configuration, keeping separately specified ceilings.
    pub(crate) fn apply_cli_options(
        &self,
        builder: SandboxBuilder,
        opts: &common::SandboxOpts,
    ) -> anyhow::Result<SandboxBuilder> {
        let mut builder = common::apply_sandbox_opts_after_config(builder, opts)?;

        // Changing the starting size through the builder can raise a ceiling.
        // An explicit ceiling is changed by its corresponding flag.
        if let Some(max_cpus) = self.explicit_max_cpus.filter(|_| opts.max_cpus.is_none()) {
            builder = builder.max_cpus(max_cpus);
        }
        if let Some(max_memory) = self
            .explicit_max_memory_mib
            .filter(|_| opts.max_memory.is_none())
        {
            builder = builder.max_memory(max_memory);
        }

        Ok(builder)
    }
}

impl ResolvedImage {
    /// Apply this rootfs source to a builder.
    pub fn apply(&self, builder: SandboxBuilder) -> anyhow::Result<SandboxBuilder> {
        Ok(match self {
            Self::Image(image) => builder.override_image(image.as_str()),
            Self::Snapshot(snapshot) => builder.override_snapshot(snapshot),
            _ => {
                let image = self.image_builder()?;
                builder.override_image_with(|_| image)
            }
        })
    }

    fn rootfs_source(&self) -> anyhow::Result<RootfsSource> {
        match self {
            Self::Image(image) => Ok(image.as_str().into_rootfs_source()?),
            _ => Ok(self.image_builder()?.build()?),
        }
    }

    fn image_builder(&self) -> anyhow::Result<ImageBuilder> {
        let image = ImageBuilder::new();
        Ok(match self {
            Self::Oci {
                reference,
                upper_size,
            } => match upper_size {
                Some(value) => image
                    .oci(reference)
                    .root_disk(parse_size("image.upper_size", value)?),
                None => image.oci(reference),
            },
            Self::Disk { path, fstype } => {
                let image = image.disk(path);
                match fstype {
                    Some(fstype) => image.fstype(fstype),
                    None => image,
                }
            }
            Self::Bind(path) => image.bind(path),
            Self::Image(_) | Self::Snapshot(_) => {
                unreachable!("handled before image builder lowering")
            }
        })
    }

    /// Human-readable source label used by pull progress and installed aliases.
    pub fn display(&self) -> String {
        match self {
            Self::Image(value) | Self::Snapshot(value) => value.clone(),
            Self::Oci { reference, .. } => reference.clone(),
            Self::Disk { path, .. } | Self::Bind(path) => path.display().to_string(),
        }
    }

    /// OCI reference suitable for install-time pre-pulling, when applicable.
    pub fn oci_reference(&self) -> Option<&str> {
        match self {
            Self::Image(value) if !looks_like_local_path(value) => Some(value),
            Self::Oci { reference, .. } => Some(reference),
            Self::Image(_) | Self::Disk { .. } | Self::Bind(_) | Self::Snapshot(_) => None,
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl From<DiskFormatInput> for DiskImageFormat {
    fn from(value: DiskFormatInput) -> Self {
        match value {
            DiskFormatInput::Qcow2 => Self::Qcow2,
            DiskFormatInput::Raw => Self::Raw,
            DiskFormatInput::Vmdk => Self::Vmdk,
        }
    }
}

impl From<VolumeKindInput> for VolumeKind {
    fn from(value: VolumeKindInput) -> Self {
        match value {
            VolumeKindInput::Dir => Self::Directory,
            VolumeKindInput::Disk => Self::Disk,
        }
    }
}

impl From<StatVirtualizationInput> for StatVirtualization {
    fn from(value: StatVirtualizationInput) -> Self {
        match value {
            StatVirtualizationInput::Strict => Self::Strict,
            StatVirtualizationInput::Relaxed => Self::Relaxed,
            StatVirtualizationInput::Off => Self::Off,
        }
    }
}

impl From<HostPermissionsInput> for HostPermissions {
    fn from(value: HostPermissionsInput) -> Self {
        match value {
            HostPermissionsInput::Private => Self::Private,
            HostPermissionsInput::Mirror => Self::Mirror,
        }
    }
}

impl<'de> Deserialize<'de> for SecretValueInput {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct SecretValueVisitor;

        impl<'de> Visitor<'de> for SecretValueVisitor {
            type Value = SecretValueInput;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(
                    "a string or a secret source object (`{ store: ... }`, `{ env: ... }`, `{ literal: ... }`, or `{ template: ... }`)",
                )
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(SecretValueInput::Literal(value.to_string()))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(SecretValueInput::Literal(value))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let Some((key, value)) = map.next_entry::<String, String>()? else {
                    return Err(de::Error::custom(
                        "value must contain exactly one of `store`, `env`, `literal`, or `template`",
                    ));
                };

                if map.next_entry::<String, de::IgnoredAny>()?.is_some() {
                    return Err(de::Error::custom(
                        "value must contain exactly one of `store`, `env`, `literal`, or `template`",
                    ));
                }

                let object = match key.as_str() {
                    "store" => SecretValueObject::Store(value),
                    "env" | ENV_SENTINEL_KEY => SecretValueObject::Env(value),
                    "literal" => SecretValueObject::Literal(value),
                    "template" => SecretValueObject::Template(value),
                    _ => {
                        return Err(de::Error::unknown_field(
                            &key,
                            &["store", "env", "literal", "template"],
                        ));
                    }
                };

                Ok(SecretValueInput::Object(object))
            }
        }

        deserializer.deserialize_any(SecretValueVisitor)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions: Loading and Resolution
//--------------------------------------------------------------------------------------------------

/// Load and merge the root and scoped sparse configuration inputs.
pub fn resolve(sources: &SandboxConfigSources) -> anyhow::Result<ResolvedSandboxConfig> {
    let mode = ConfigResolution::Launch {
        replace_file_vsock: false,
    };
    resolve_config(sources, mode)
}

/// Resolve files for a launch that will apply explicit CLI options afterward.
pub(crate) fn resolve_for_launch(opts: &SandboxOpts) -> anyhow::Result<ResolvedSandboxConfig> {
    let mode = ConfigResolution::Launch {
        replace_file_vsock: !opts.vsock.is_empty(),
    };
    resolve_config(&opts.config, mode)
}

/// Find the configured snapshot when deciding whether to reuse a named sandbox.
pub(crate) fn snapshot_source_for_reuse(sources: &SandboxConfigSources) -> Option<String> {
    let resolved = resolve_config(sources, ConfigResolution::Reuse).ok()?;
    match resolved.image {
        Some(ResolvedImage::Snapshot(source)) => Some(source),
        _ => None,
    }
}

/// Check a complete Sandboxfile without a backend, network, or runtime state.
pub fn check(sources: &SandboxConfigSources) -> anyhow::Result<()> {
    let resolved = resolve_config(sources, ConfigResolution::Check)?;
    let image = resolved.image.ok_or_else(|| {
        anyhow::anyhow!("missing required sandbox field `image`; set `image` in the checked file")
    })?;
    let mut patch = SandboxConfigPatch::new().spec(resolved.config_patch);
    patch.spec.name = Some("config-check".to_string());
    let snapshot = if let ResolvedImage::Snapshot(source) = &image {
        use crate::snapshot_source::{SnapshotLaunchSource, SnapshotSourceArgs};

        let source = SnapshotSourceArgs::default()
            .resolve(Some(source), false)?
            .expect("a configured snapshot supplies a source")
            .anchor_paths(&std::env::current_dir()?)?;
        Some(match source {
            SnapshotLaunchSource::Group { name, .. } => {
                microsandbox::snapshot::SnapshotReference::auto(name)
            }
            SnapshotLaunchSource::Paths { paths, .. } => {
                microsandbox::snapshot::SnapshotReference::path(paths[0].to_string_lossy())
            }
        })
    } else {
        patch.spec.image = Some(image.rootfs_source()?);
        None
    };
    SandboxConfig::validate_offline(patch, snapshot)?;
    Ok(())
}

fn resolve_config(
    sources: &SandboxConfigSources,
    mode: ConfigResolution,
) -> anyhow::Result<ResolvedSandboxConfig> {
    let mut input = SandboxConfigInput::default();
    let mut image = None;
    let mut registry_auth = None;
    for source in sources.iter() {
        let contribution = match source.kind {
            SandboxConfigKind::Root => {
                let contribution = load_root(&source.path)?;
                let contribution_image = contribution
                    .image
                    .as_ref()
                    .map(resolve_image_input)
                    .transpose()?;
                let contribution_registry_auth = contribution
                    .registry
                    .as_ref()
                    .map(resolve_registry_auth)
                    .transpose()?
                    .flatten();

                if contribution_image.is_some() {
                    image = contribution_image.clone();
                }
                if contribution_registry_auth.is_some() {
                    registry_auth = contribution_registry_auth.clone();
                }
                contribution
            }
            SandboxConfigKind::Network => {
                reject_scoped_wrapper(&source.path, "network", "--net-conf")?;
                let network = load_typed_at::<NetworkConfigInput>(
                    &source.path,
                    "network config",
                    vec!["network".to_string()],
                )?;
                SandboxConfigInput {
                    network: Some(NetworkInput::Object(Box::new(network))),
                    ..SandboxConfigInput::default()
                }
            }
            SandboxConfigKind::Resources => {
                let scoped = load_typed::<ResourceConfigInput>(&source.path, "resource config")?;
                SandboxConfigInput {
                    cpus: scoped.cpus,
                    max_cpus: scoped.max_cpus,
                    memory: scoped.memory,
                    max_memory: scoped.max_memory,
                    max_duration: scoped.max_duration,
                    idle_timeout: scoped.idle_timeout,
                    rlimits: scoped.rlimits,
                    ..SandboxConfigInput::default()
                }
            }
            SandboxConfigKind::Runtime => {
                let scoped = load_typed::<RuntimeConfigInput>(&source.path, "runtime config")?;
                SandboxConfigInput {
                    workdir: scoped.workdir,
                    shell: scoped.shell,
                    user: scoped.user,
                    hostname: scoped.hostname,
                    guest_clock: scoped.guest_clock,
                    events: scoped.events,
                    security: scoped.security,
                    entrypoint: scoped.entrypoint,
                    cmd: scoped.cmd,
                    env: scoped.env,
                    labels: scoped.labels,
                    init: scoped.init,
                    ..SandboxConfigInput::default()
                }
            }
            SandboxConfigKind::Filesystem => {
                let mut scoped =
                    load_typed::<FilesystemConfigInput>(&source.path, "filesystem config")?;
                absolutize_filesystem_input(&mut scoped, config_base(&source.path)?);
                SandboxConfigInput {
                    mounts: scoped.mounts,
                    patch_files: scoped.patch_files,
                    patches: scoped.patches,
                    ..SandboxConfigInput::default()
                }
            }
            SandboxConfigKind::Secrets => {
                reject_scoped_wrapper(&source.path, "secrets", "--secret-conf")?;
                let secrets = load_typed_at::<BTreeMap<String, SecretInput>>(
                    &source.path,
                    "secret config",
                    vec!["secrets".to_string()],
                )?;
                SandboxConfigInput {
                    secrets: Some(secrets),
                    ..SandboxConfigInput::default()
                }
            }
            SandboxConfigKind::Scripts => {
                reject_scoped_wrapper(&source.path, "scripts", "--script-conf")?;
                let scripts =
                    load_typed::<BTreeMap<String, String>>(&source.path, "script config")?;
                SandboxConfigInput {
                    scripts: Some(scripts),
                    ..SandboxConfigInput::default()
                }
            }
        };

        SandboxConfigInputPatch::from_present_fields(contribution).apply_to(&mut input);
    }

    input.normalize();

    // Reuse keeps the running or stored routes. An explicit CLI list replaces the file routes.
    // Neither operation needs to validate file routes that it will not apply.
    if matches!(
        mode,
        ConfigResolution::Reuse
            | ConfigResolution::Launch {
                replace_file_vsock: true
            }
    ) {
        input.vsock = None;
    }

    let config_scripts = input.scripts.clone().unwrap_or_default();
    for name in config_scripts.keys() {
        validate_script_name(name)?;
    }

    let inspect_host_sources = !matches!(mode, ConfigResolution::Check);
    let config_patch = materialize_config_patch(&input, inspect_host_sources)?;
    #[cfg(feature = "net")]
    let config_patch = {
        let network = materialize_network_patch(
            input.network.as_ref(),
            input.secrets.as_ref(),
            input.secret_violation_action.as_ref(),
        )?;
        config_patch.network(network)
    };
    let record_events = input
        .events
        .as_ref()
        .and_then(|events| events.record.clone());
    #[cfg(not(feature = "net"))]
    if input.network.is_some()
        || input.secrets.is_some()
        || input.secret_violation_action.is_some()
        || record_events
            .as_ref()
            .is_some_and(|categories| !categories.is_empty())
    {
        anyhow::bail!("network and secret config require an msb build with networking enabled");
    }

    Ok(ResolvedSandboxConfig {
        record_events,
        explicit_max_cpus: input.max_cpus,
        explicit_max_memory_mib: input
            .max_memory
            .as_ref()
            .and(config_patch.resources.max_memory_mib),
        #[cfg(test)]
        input,
        config_patch,
        config_scripts,
        image,
        registry_auth,
        loaded: sources.any(),
    })
}

fn load_root(path: &Path) -> anyhow::Result<SandboxConfigInput> {
    let mut value = parse_yaml_value(path, "sandbox configuration")?;
    reject_project_only_fields(&value, path)?;
    interpolate_value(&mut value, &mut Vec::new()).map_err(|err| {
        anyhow::anyhow!("invalid sandbox configuration {}: {err}", path.display())
    })?;
    normalize_root_sections(&mut value).map_err(|err| {
        anyhow::anyhow!("invalid sandbox configuration {}: {err}", path.display())
    })?;
    let mut input: SandboxConfigInput = serde_json::from_value(value).map_err(|err| {
        anyhow::anyhow!("invalid sandbox configuration {}: {err}", path.display())
    })?;
    absolutize_input(&mut input, config_base(path)?);
    // Top-level `ports` is syntax sugar within this source. Normalize it before higher-precedence
    // scoped sources merge so a later network list can replace the root list as documented.
    input.normalize();
    Ok(input)
}

fn normalize_root_sections(value: &mut Value) -> anyhow::Result<()> {
    let Some(root) = value.as_object_mut() else {
        return Ok(());
    };

    // Normalize each file before layering so flat and nested keys have equal precedence.
    flatten_root_section::<ResourceConfigInput>(root, "resources")?;
    flatten_root_section::<RuntimeConfigInput>(root, "runtime")?;
    flatten_root_section::<FilesystemConfigInput>(root, "filesystem")
}

fn flatten_root_section<T: DeserializeOwned>(
    root: &mut serde_json::Map<String, Value>,
    name: &str,
) -> anyhow::Result<()> {
    let Some(section) = root.remove(name) else {
        return Ok(());
    };
    // Use the scoped file's schema to validate field names and types.
    T::deserialize(&section).map_err(|err| anyhow::anyhow!("`{name}`: {err}"))?;

    let Value::Object(fields) = section else {
        anyhow::bail!("`{name}` must be a mapping");
    };
    for (key, value) in fields {
        anyhow::ensure!(
            !root.contains_key(&key),
            "specify `{key}` or `{name}.{key}`, not both in one file"
        );
        root.insert(key, value);
    }
    Ok(())
}

fn load_typed<T: DeserializeOwned>(path: &Path, kind: &str) -> anyhow::Result<T> {
    load_typed_at(path, kind, Vec::new())
}

fn load_typed_at<T: DeserializeOwned>(
    path: &Path,
    kind: &str,
    mut interpolation_path: Vec<String>,
) -> anyhow::Result<T> {
    let mut value = parse_yaml_value(path, kind)?;
    interpolate_value(&mut value, &mut interpolation_path)
        .map_err(|err| anyhow::anyhow!("invalid {kind} {}: {err}", path.display()))?;
    serde_json::from_value(value)
        .map_err(|err| anyhow::anyhow!("invalid {kind} {}: {err}", path.display()))
}

fn parse_yaml_value(path: &Path, kind: &str) -> anyhow::Result<Value> {
    let text = fs::read_to_string(path)
        .map_err(|err| anyhow::anyhow!("failed to read {kind} {}: {err}", path.display()))?;
    if text.len() > MAX_CONFIG_BYTES {
        anyhow::bail!(
            "{kind} {} exceeds the {} MiB input limit",
            path.display(),
            MAX_CONFIG_BYTES / (1024 * 1024)
        );
    }
    reject_yaml_extensions(&text, path)?;

    serde_saphyr::from_str_with_options(&text, yaml_options())
        .map_err(|err| anyhow::anyhow!("invalid {kind} {}: {err}", path.display()))
}

fn yaml_options() -> Options {
    serde_saphyr::options! {
        budget: serde_saphyr::budget! {
            max_reader_input_bytes: Some(MAX_CONFIG_BYTES),
            max_events: 250_000,
            max_aliases: 0,
            max_anchors: 0,
            max_depth: 64,
            max_inclusion_depth: 0,
            max_documents: 1,
            max_nodes: 100_000,
            max_total_scalar_bytes: MAX_CONFIG_BYTES,
            max_total_comment_bytes: MAX_CONFIG_BYTES,
            max_merge_keys: 0,
        },
        duplicate_keys: DuplicateKeyPolicy::Error,
        merge_keys: MergeKeyPolicy::Error,
        strict_booleans: true,
        no_schema: true,
    }
}

fn reject_yaml_extensions(text: &str, path: &Path) -> anyhow::Result<()> {
    let parser = Parser::new_from_str(text).keep_tags(true);
    for result in parser {
        let (event, span) =
            result.map_err(|err| anyhow::anyhow!("invalid YAML in {}: {err}", path.display()))?;
        if matches!(event, Event::Alias(_)) || event.anchor_id().is_some() {
            anyhow::bail!(
                "{}:{}:{}: YAML anchors and aliases are not supported",
                path.display(),
                span.start.line() + 1,
                span.start.col() + 1
            );
        }
        if event.tag().is_some_and(|tag| tag.is_custom()) {
            anyhow::bail!(
                "{}:{}:{}: custom YAML tags are not supported",
                path.display(),
                span.start.line() + 1,
                span.start.col() + 1
            );
        }
    }
    Ok(())
}

fn interpolate_value(value: &mut Value, path: &mut Vec<String>) -> anyhow::Result<()> {
    match value {
        Value::String(text) => {
            if is_uninterpolated_secret_field_path(path) {
                // Keep secret source identifiers (`env`, `store`, `password_store`)
                // and `value.literal` verbatim without `${...}` expansion.
            } else if is_secret_value_path(path)
                && let Some(name) = exact_env_reference(text)
            {
                *value = Value::Object(serde_json::Map::from_iter([(
                    ENV_SENTINEL_KEY.to_string(),
                    Value::String(name),
                )]));
            } else {
                *text = interpolate_string(text)?;
            }
        }
        Value::Array(values) => {
            for (index, value) in values.iter_mut().enumerate() {
                path.push(index.to_string());
                interpolate_value(value, path)?;
                path.pop();
            }
        }
        Value::Object(map) => {
            for (key, value) in map.iter_mut() {
                path.push(key.clone());
                interpolate_value(value, path)?;
                path.pop();
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
    Ok(())
}

fn is_secret_value_path(path: &[String]) -> bool {
    path.last().is_some_and(|part| part == "value") && path.iter().any(|part| part == "secrets")
}

fn is_uninterpolated_secret_field_path(path: &[String]) -> bool {
    matches!(
        path,
        [secrets, _, value, key]
            if secrets == "secrets"
                && value == "value"
                && matches!(key.as_str(), "literal" | "env" | "store" | ENV_SENTINEL_KEY)
    ) || matches!(
        path,
        [network, proxy, field]
            if network == "network" && proxy == "proxy" && field == "password_store"
    )
}

fn exact_env_reference(value: &str) -> Option<String> {
    let body = value.strip_prefix("${")?.strip_suffix('}')?;
    valid_env_name(body).then(|| body.to_string())
}

fn interpolate_string(input: &str) -> anyhow::Result<String> {
    let mut output = String::with_capacity(input.len());
    let mut remaining = input;
    while let Some(start) = remaining.find("${") {
        output.push_str(&remaining[..start]);
        let after = &remaining[start + 2..];
        let end = after
            .find('}')
            .ok_or_else(|| anyhow::anyhow!("unclosed environment reference in {input:?}"))?;
        let name = &after[..end];
        if !valid_env_name(name) {
            anyhow::bail!(
                "unsupported environment expression `${{{name}}}`; only `${{NAME}}` is allowed"
            );
        }
        let value = std::env::var(name)
            .map_err(|_| anyhow::anyhow!("environment variable {name:?} is not set"))?;
        output.push_str(&value);
        remaining = &after[end + 1..];
    }
    output.push_str(remaining);
    Ok(output)
}

fn valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|ch| ch == '_' || ch.is_ascii_alphabetic())
        && chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
}

fn reject_scoped_wrapper(path: &Path, wrapper: &str, flag: &str) -> anyhow::Result<()> {
    let value = parse_yaml_value(path, "scoped config")?;
    if value
        .as_object()
        .is_some_and(|map| map.contains_key(wrapper))
    {
        anyhow::bail!(
            "{}: {flag} expects the contents without a `{wrapper}:` wrapper; use --file for a root-shaped file",
            path.display()
        );
    }
    Ok(())
}

fn reject_project_only_fields(value: &Value, path: &Path) -> anyhow::Result<()> {
    let Some(map) = value.as_object() else {
        return Ok(());
    };
    let project_only = [
        "sandboxes",
        "layers",
        "volumes",
        "depends_on",
        "name",
        "description",
    ];
    let Some(field) = project_only
        .into_iter()
        .find(|field| map.contains_key(*field))
    else {
        return Ok(());
    };

    anyhow::bail!(
        "{}: `{field}` is project-only and is not valid in sandbox configuration; use `msb compose --conf {}` for a Composefile",
        path.display(),
        path.display()
    )
}

fn config_base(path: &Path) -> anyhow::Result<PathBuf> {
    let absolute = fs::canonicalize(path).map_err(|err| {
        anyhow::anyhow!("failed to resolve config path {}: {err}", path.display())
    })?;
    Ok(absolute
        .parent()
        .expect("a canonical file path has a parent")
        .to_path_buf())
}

fn merge_secrets(base: &mut BTreeMap<String, SecretInput>, higher: BTreeMap<String, SecretInput>) {
    for (name, higher) in higher {
        match base.get_mut(&name) {
            Some(current) => SecretInputPatch::from_present_fields(higher).apply_to(current),
            None => {
                base.insert(name, higher);
            }
        }
    }
}

fn merge_network(base: &mut NetworkInput, higher: NetworkInput) {
    let higher = higher.into_object();
    let replaces_policy =
        higher.policy.is_some() || higher.allow.is_some() || higher.deny.is_some();
    let base = base.object_mut();
    if replaces_policy {
        // A source that supplies policy input replaces the complete lower-layer policy.
        base.policy = None;
        base.allow = None;
        base.deny = None;
    }
    NetworkConfigInputPatch::from_present_fields(higher).apply_to(base);
}

//--------------------------------------------------------------------------------------------------
// Functions: Path Resolution
//--------------------------------------------------------------------------------------------------

fn absolutize_input(input: &mut SandboxConfigInput, base: PathBuf) {
    if let Some(image) = &mut input.image {
        absolutize_image(image, &base);
    }
    if let Some(mounts) = &mut input.mounts {
        absolutize_mounts(mounts, &base);
    }
    if let Some(paths) = &mut input.patch_files {
        for path in paths {
            absolutize(path, &base);
        }
    }
    if let Some(patches) = &mut input.patches {
        absolutize_patch_inputs(patches, &base);
    }
    if let Some(vsock) = &mut input.vsock {
        vsock.base = base;
    }
}

fn absolutize_filesystem_input(input: &mut FilesystemConfigInput, base: PathBuf) {
    if let Some(mounts) = &mut input.mounts {
        absolutize_mounts(mounts, &base);
    }
    if let Some(paths) = &mut input.patch_files {
        for path in paths {
            absolutize(path, &base);
        }
    }
    if let Some(patches) = &mut input.patches {
        absolutize_patch_inputs(patches, &base);
    }
}

fn absolutize_image(image: &mut ImageInput, base: &Path) {
    match image {
        ImageInput::String(value) if looks_like_local_path(value) => {
            *value = absolute_path(Path::new(value), base)
                .to_string_lossy()
                .into_owned();
        }
        ImageInput::Object(object) => {
            if let Some(path) = &mut object.disk {
                absolutize(path, base);
            }
            if let Some(path) = &mut object.bind {
                absolutize(path, base);
            }
            if let Some(snapshot) = &mut object.snapshot
                && crate::snapshot_source::explicit_path(snapshot)
                // Keep foreign absolute paths intact so launch can refuse them on
                // this host, rather than disguising them as config-relative names.
                && (cfg!(windows) || !crate::snapshot_source::windows_root(snapshot))
            {
                *snapshot = absolute_path(Path::new(snapshot), base)
                    .to_string_lossy()
                    .into_owned();
            }
        }
        ImageInput::String(_) => {}
    }
}

fn absolutize_mounts(mounts: &mut [MountInput], base: &Path) {
    // Preserve empty bind sources for validation after the config layers merge.
    for mount in mounts {
        match mount {
            MountInput::String(spec) => {
                if let Some(index) = bind_mount_separator(spec)
                    && !spec.starts_with(":/")
                {
                    // YAML string mounts have always been config-relative bind
                    // paths, including bare sources such as `src`.
                    let source = absolute_path(Path::new(&spec[..index]), base);
                    *spec = format!("{}{}", source.display(), &spec[index..]);
                }
            }
            MountInput::Object(object) => {
                if let Some(path) = &mut object.bind
                    && !path.as_os_str().is_empty()
                {
                    absolutize(path, base);
                }
                if let Some(path) = &mut object.disk {
                    absolutize(path, base);
                }
            }
        }
    }
}

fn absolutize_patch_inputs(patches: &mut [PatchInput], base: &Path) {
    for patch in patches {
        match patch {
            PatchInput::CopyFile(input) => absolutize(&mut input.src, base),
            PatchInput::CopyDir(input) => absolutize(&mut input.src, base),
            PatchInput::Text(_)
            | PatchInput::File(_)
            | PatchInput::Symlink(_)
            | PatchInput::Mkdir(_)
            | PatchInput::Remove(_)
            | PatchInput::Append(_) => {}
        }
    }
}

fn absolutize(path: &mut PathBuf, base: &Path) {
    if path.is_relative() {
        *path = base.join(&*path);
    }
}

fn absolute_path(path: &Path, base: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

fn looks_like_local_path(value: &str) -> bool {
    value == "."
        || value == ".."
        || value.starts_with("./")
        || value.starts_with("../")
        || value.starts_with('/')
        || cfg!(windows) && value.as_bytes().get(1) == Some(&b':')
}

fn bind_mount_separator(spec: &str) -> Option<usize> {
    spec.char_indices().find_map(|(index, ch)| {
        (ch == ':' && !(cfg!(windows) && index == 1 && spec.as_bytes()[0].is_ascii_alphabetic()))
            .then_some(index)
    })
}

//--------------------------------------------------------------------------------------------------
// Functions: Image and Runtime
//--------------------------------------------------------------------------------------------------

fn materialize_config_patch(
    input: &SandboxConfigInput,
    inspect_host_sources: bool,
) -> anyhow::Result<SandboxSpecPatch> {
    let mut config_patch = SandboxSpecPatch::new();
    if let Some(policy) = input.pull_policy {
        config_patch = config_patch.pull_policy(match policy {
            PullPolicyInput::Missing => PullPolicy::IfMissing,
            PullPolicyInput::Always => PullPolicy::Always,
            PullPolicyInput::Never => PullPolicy::Never,
        });
    }

    let mut resources = SandboxResourcesPatch::new();
    if let Some(cpus) = input.cpus {
        resources = resources.cpus(cpus);
    }
    if let Some(max_cpus) = input.max_cpus.or(input.cpus) {
        resources = resources.max_cpus(max_cpus);
    }
    let memory = input
        .memory
        .as_deref()
        .map(|value| parse_size("memory", value))
        .transpose()?;
    if let Some(memory) = memory {
        resources = resources.memory_mib(memory);
    }
    let max_memory = input
        .max_memory
        .as_deref()
        .map(|value| parse_size("max_memory", value))
        .transpose()?;
    if let Some(max_memory) = max_memory.or(memory) {
        resources = resources.max_memory_mib(max_memory);
    }
    config_patch = config_patch.resources(resources);

    let mut lifecycle = SandboxPolicyPatch::new();
    if let Some(duration) = &input.max_duration {
        lifecycle = lifecycle.max_duration_secs(parse_duration_secs(duration)?);
    }
    if let Some(duration) = &input.idle_timeout {
        lifecycle = lifecycle.idle_timeout_secs(parse_duration_secs(duration)?);
    }
    config_patch = config_patch.lifecycle(lifecycle);

    if let Some(rlimits) = &input.rlimits {
        let values = rlimits
            .iter()
            .map(|input| {
                let resource = RlimitResource::try_from(input.resource.as_str())
                    .map_err(anyhow::Error::msg)?;
                Ok(Rlimit {
                    resource,
                    soft: input.soft,
                    hard: input.hard.unwrap_or(input.soft),
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        config_patch = config_patch.rlimits(values);
    }

    let mut runtime = SandboxRuntimeOptionsPatch::new();
    if let Some(value) = &input.workdir {
        runtime = runtime.workdir(value.clone());
    }
    if let Some(value) = &input.shell {
        validate_shell(value)?;
        runtime = runtime.shell(value.clone());
    }
    if let Some(value) = &input.user {
        runtime = runtime.user(value.clone());
    }
    if let Some(value) = &input.hostname {
        runtime = runtime.hostname(value.clone());
    }
    if let Some(value) = input.guest_clock {
        runtime = runtime.guest_clock(value);
    }
    if let Some(value) = input.security {
        config_patch = config_patch.security_profile(match value {
            SecurityInput::Default => SecurityProfile::Default,
            SecurityInput::Restricted => SecurityProfile::Restricted,
        });
    }
    if let Some(value) = &input.entrypoint {
        runtime = runtime.entrypoint(value.clone());
    }
    if let Some(value) = &input.cmd {
        runtime = runtime.cmd(value.clone());
    }
    if let Some(value) = &input.env {
        config_patch = config_patch.env(
            value
                .iter()
                .map(|(key, value)| EnvVar::new(key, value))
                .collect(),
        );
    }
    if let Some(value) = &input.labels {
        config_patch = config_patch.labels(value.clone());
    }
    if let Some(value) = &input.init {
        config_patch = config_patch.init(materialize_init(value)?);
    }
    config_patch = config_patch.runtime(runtime);

    if let Some(vsock) = &input.vsock {
        let routes = vsock
            .routes
            .iter()
            .map(|route| parse_vsock_route(route, "vsock", Some(&vsock.base)))
            .collect::<anyhow::Result<Vec<_>>>()?;
        config_patch = config_patch.vsock(VsockSpecPatch::new().routes(routes));
    }

    if let Some(mounts) = &input.mounts {
        config_patch = config_patch.mounts(
            mounts
                .iter()
                .map(materialize_mount)
                .collect::<anyhow::Result<Vec<_>>>()?,
        );
    }
    if input.patch_files.is_some() || input.patches.is_some() {
        let mut patches = match &input.patch_files {
            Some(paths) => materialize_patch_files(paths, inspect_host_sources)?,
            None => Vec::new(),
        };
        if let Some(inline) = &input.patches {
            patches.extend(
                inline
                    .iter()
                    .map(|input| materialize_patch(input, inspect_host_sources))
                    .collect::<anyhow::Result<Vec<_>>>()?,
            );
        }
        config_patch = config_patch.patches(patches);
    }

    Ok(config_patch)
}

fn materialize_init(init: &InitInput) -> anyhow::Result<HandoffInit> {
    let Some(cmd) = init.cmd.clone() else {
        anyhow::bail!("init.cmd is required when init configuration is present");
    };
    if cmd != microsandbox_protocol::HANDOFF_INIT_AUTO && !cmd.starts_with('/') {
        anyhow::bail!("init.cmd must be an absolute guest path or `auto`, got {cmd:?}");
    }
    Ok(HandoffInit {
        cmd,
        args: init.args.clone().unwrap_or_default(),
        env: init.env.clone().unwrap_or_default().into_iter().collect(),
    })
}

fn resolve_image_input(input: &ImageInput) -> anyhow::Result<ResolvedImage> {
    match input {
        ImageInput::String(value) => Ok(ResolvedImage::Image(value.clone())),
        ImageInput::Object(object) => {
            let count = usize::from(object.oci.is_some())
                + usize::from(object.snapshot.is_some())
                + usize::from(object.disk.is_some())
                + usize::from(object.bind.is_some())
                + usize::from(object.layer.is_some());
            if count != 1 {
                anyhow::bail!(
                    "image object must contain exactly one of `oci`, `snapshot`, `disk`, or `bind`"
                );
            }
            if object.layer.is_some() {
                anyhow::bail!(
                    "`image.layer` is project-only and cannot be used in sandbox configuration; use a published OCI reference"
                );
            }
            if let Some(reference) = &object.oci {
                if object.fstype.is_some() {
                    anyhow::bail!("image.fstype is only valid with image.disk");
                }
                if let Some(size) = &object.upper_size {
                    parse_size("image.upper_size", size)?;
                }
                return Ok(ResolvedImage::Oci {
                    reference: reference.clone(),
                    upper_size: object.upper_size.clone(),
                });
            }
            if object.upper_size.is_some() {
                anyhow::bail!("image.upper_size is only valid with image.oci");
            }
            if let Some(snapshot) = &object.snapshot {
                if object.fstype.is_some() {
                    anyhow::bail!("image.fstype is only valid with image.disk");
                }
                return Ok(ResolvedImage::Snapshot(snapshot.clone()));
            }
            if let Some(path) = &object.disk {
                return Ok(ResolvedImage::Disk {
                    path: path.clone(),
                    fstype: object.fstype.clone(),
                });
            }
            if object.fstype.is_some() {
                anyhow::bail!("image.fstype is only valid with image.disk");
            }
            Ok(ResolvedImage::Bind(
                object
                    .bind
                    .clone()
                    .expect("exactly one image source was checked"),
            ))
        }
    }
}

fn parse_size(field: &str, value: &str) -> anyhow::Result<u32> {
    ui::parse_size_mib(value).map_err(|err| anyhow::anyhow!("{field}: {err}"))
}

fn resolve_registry_auth(registry: &RegistryInput) -> anyhow::Result<Option<RegistryAuth>> {
    match (&registry.username, &registry.password_env) {
        (None, None) => Ok(None),
        (Some(username), Some(password_env)) => {
            let password = std::env::var(password_env).map_err(|_| {
                anyhow::anyhow!(
                    "registry password environment variable {password_env:?} is not set"
                )
            })?;
            Ok(Some(RegistryAuth::Basic {
                username: username.clone(),
                password,
            }))
        }
        _ => {
            anyhow::bail!("registry.username and registry.password_env must be specified together")
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions: Mounts and Patches
//--------------------------------------------------------------------------------------------------

fn materialize_mount(input: &MountInput) -> anyhow::Result<VolumeMount> {
    match input {
        MountInput::String(spec) => materialize_bind_mount(spec),
        MountInput::Object(object) => materialize_mount_object(object),
    }
}

fn materialize_mount_object(object: &MountObject) -> anyhow::Result<VolumeMount> {
    let source_count = usize::from(object.bind.is_some())
        + usize::from(object.named.is_some())
        + usize::from(object.tmpfs.is_some())
        + usize::from(object.disk.is_some());
    if source_count != 1 {
        anyhow::bail!(
            "mount object must contain exactly one of `bind`, `named`, `tmpfs`, or `disk`"
        );
    }
    let target = object
        .target
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("mount.target is required"))?;
    if !target.starts_with('/') {
        anyhow::bail!("mount.target must be an absolute guest path, got {target:?}");
    }
    if object.create.is_some() && object.named.is_none() {
        anyhow::bail!("mount.create is only valid for a named mount");
    }
    validate_named_volume_storage(object)?;
    if (object.format.is_some() || object.fstype.is_some()) && object.disk.is_none() {
        anyhow::bail!("mount.format and mount.fstype are only valid for a disk mount");
    }
    if (object.stat_virtualization.is_some() || object.host_permissions.is_some())
        && object.bind.is_none()
        && object.named.is_none()
    {
        anyhow::bail!(
            "mount.stat_virtualization and mount.host_permissions are only valid for bind or named mounts"
        );
    }
    if object.uid.is_some() != object.gid.is_some() {
        anyhow::bail!("mount.uid and mount.gid must be specified together");
    }
    if object.uid.is_some() && object.bind.is_none() && object.named.is_none() {
        anyhow::bail!("mount.uid and mount.gid are only valid for bind or named mounts");
    }

    let tmpfs_size = object
        .tmpfs
        .as_ref()
        .and_then(|tmpfs| tmpfs.size.as_deref())
        .map(|size| parse_size("mount.tmpfs.size", size))
        .transpose()?;
    let volume_size = object
        .size
        .as_deref()
        .map(|size| parse_size("mount.size", size))
        .transpose()?;
    let volume_quota = object
        .quota
        .as_deref()
        .map(|quota| parse_size("mount.quota", quota))
        .transpose()?;
    let object = object.clone();
    let mut mount = MountBuilder::new(target);
    if let Some(path) = object.bind {
        anyhow::ensure!(
            !path.as_os_str().is_empty(),
            "volume source must not be empty"
        );
        mount = mount.bind(path);
    } else if let Some(name) = object.named {
        mount = mount.named_with(name, |mut volume| {
            volume = match object.create.unwrap_or(NamedCreateInput::Existing) {
                NamedCreateInput::Existing => volume.existing(),
                NamedCreateInput::Create => volume.create(),
                NamedCreateInput::EnsureExists => volume.ensure_exists(),
            };
            if let Some(kind) = object.kind {
                volume = match kind.into() {
                    VolumeKind::Directory => volume.directory(),
                    VolumeKind::Disk => volume.disk(),
                };
            }
            if let Some(size) = volume_size {
                volume = volume.size(size);
            }
            if let Some(quota) = volume_quota {
                volume = volume.quota(quota);
            }
            volume
        });
    } else if object.tmpfs.is_some() {
        mount = mount.tmpfs();
        if let Some(size) = tmpfs_size {
            mount = mount.size(size);
        }
    } else if let Some(path) = object.disk {
        mount = mount.disk(path);
        if let Some(format) = object.format {
            mount = mount.format(format.into());
        }
        if let Some(fstype) = object.fstype {
            mount = mount.fstype(fstype);
        }
    }

    if object.readonly.unwrap_or(false) {
        mount = mount.readonly();
    }
    if object.noexec.unwrap_or(false) {
        mount = mount.noexec();
    }
    if object.nosuid.unwrap_or(false) {
        mount = mount.nosuid();
    }
    if object.nodev.unwrap_or(false) {
        mount = mount.nodev();
    }
    if let Some(policy) = object.stat_virtualization {
        mount = mount.stat_virtualization(policy.into());
    }
    if let Some(policy) = object.host_permissions {
        mount = mount.host_permissions(policy.into());
    }
    if let (Some(uid), Some(gid)) = (object.uid, object.gid) {
        mount = mount.owner(uid, gid);
    }
    mount.build().map_err(Into::into)
}

/// Reject storage options that the volume could not honor.
///
/// The SDK drops creation settings for an existing-only mount, so they must fail here instead of
/// being ignored.
fn validate_named_volume_storage(object: &MountObject) -> anyhow::Result<()> {
    let has_storage_options =
        object.kind.is_some() || object.size.is_some() || object.quota.is_some();
    if has_storage_options && object.named.is_none() {
        anyhow::bail!("mount.kind, mount.size, and mount.quota are only valid for a named mount");
    }
    if has_storage_options && matches!(object.create, None | Some(NamedCreateInput::Existing)) {
        anyhow::bail!(
            "mount.kind, mount.size, and mount.quota require mount.create to be `create` or `ensure-exists`"
        );
    }

    if !matches!(object.kind, Some(VolumeKindInput::Disk)) {
        if object.size.is_some() {
            anyhow::bail!("mount.size requires mount.kind to be `disk`");
        }
        return Ok(());
    }

    if object.size.is_none() {
        anyhow::bail!("mount.kind `disk` requires mount.size");
    }
    if object.quota.is_some() {
        anyhow::bail!("mount.kind `disk` does not support mount.quota");
    }
    if object.stat_virtualization.is_some()
        || object.host_permissions.is_some()
        || object.uid.is_some()
        || object.gid.is_some()
    {
        anyhow::bail!(
            "mount.kind `disk` does not support mount.stat_virtualization, mount.host_permissions, or mount.uid/gid"
        );
    }

    Ok(())
}

fn materialize_patch_files(
    paths: &[PathBuf],
    inspect_host_sources: bool,
) -> anyhow::Result<Vec<Patch>> {
    let mut patches = Vec::new();
    for path in paths {
        let mut patch_file = load_typed::<PatchFileInput>(path, "rootfs patch file")?;
        let base = config_base(path)?;
        absolutize_patch_inputs(&mut patch_file.patches, &base);
        for input in &patch_file.patches {
            patches.push(materialize_patch(input, inspect_host_sources)?);
        }
    }
    Ok(patches)
}

fn materialize_patch(input: &PatchInput, inspect_host_sources: bool) -> anyhow::Result<Patch> {
    match input {
        PatchInput::Text(input) => Ok(Patch::Text {
            path: validate_guest_path("patch.text.path", &input.path)?,
            content: input.content.clone(),
            mode: parse_mode(input.mode.as_deref())?,
            replace: input.replace,
        }),
        PatchInput::File(input) => Ok(Patch::File {
            path: validate_guest_path("patch.file.path", &input.path)?,
            content: base64::engine::general_purpose::STANDARD
                .decode(&input.content_base64)
                .map_err(|err| anyhow::anyhow!("patch.file.content_base64: {err}"))?,
            mode: parse_mode(input.mode.as_deref())?,
            replace: input.replace,
        }),
        PatchInput::CopyFile(input) => {
            if inspect_host_sources {
                validate_host_patch_source("patch.copy_file.src", &input.src, false)?;
            }
            Ok(Patch::CopyFile {
                src: input.src.clone(),
                dst: validate_guest_path("patch.copy_file.dst", &input.dst)?,
                mode: parse_mode(input.mode.as_deref())?,
                replace: input.replace,
            })
        }
        PatchInput::CopyDir(input) => {
            if inspect_host_sources {
                validate_host_patch_source("patch.copy_dir.src", &input.src, true)?;
            }
            Ok(Patch::CopyDir {
                src: input.src.clone(),
                dst: validate_guest_path("patch.copy_dir.dst", &input.dst)?,
                replace: input.replace,
            })
        }
        PatchInput::Symlink(input) => Ok(Patch::Symlink {
            target: input.target.clone(),
            link: validate_guest_path("patch.symlink.link", &input.link)?,
            replace: input.replace,
        }),
        PatchInput::Mkdir(input) => Ok(Patch::Mkdir {
            path: validate_guest_path("patch.mkdir.path", &input.path)?,
            mode: parse_mode(input.mode.as_deref())?,
        }),
        PatchInput::Remove(input) => Ok(Patch::Remove {
            path: validate_guest_path("patch.remove.path", &input.path)?,
        }),
        PatchInput::Append(input) => Ok(Patch::Append {
            path: validate_guest_path("patch.append.path", &input.path)?,
            content: input.content.clone(),
        }),
    }
}

fn parse_mode(value: Option<&str>) -> anyhow::Result<Option<u32>> {
    value
        .map(|value| {
            if value.len() != 4 || !value.bytes().all(|byte| matches!(byte, b'0'..=b'7')) {
                anyhow::bail!("mode must be a quoted four-digit octal string such as \"0644\"");
            }
            let mode = u32::from_str_radix(value, 8)
                .map_err(|_| anyhow::anyhow!("invalid octal mode {value:?}"))?;
            if mode > 0o7777 {
                anyhow::bail!("mode is outside the supported 0000..7777 range");
            }
            Ok(mode)
        })
        .transpose()
}

fn validate_guest_path(field: &str, value: &str) -> anyhow::Result<String> {
    if value.is_empty() || !value.starts_with('/') {
        anyhow::bail!("{field} must be an absolute guest path, got {value:?}");
    }
    if value.as_bytes().contains(&0) {
        anyhow::bail!("{field} must not contain a NUL byte");
    }
    Ok(value.to_string())
}

fn validate_host_patch_source(field: &str, path: &Path, directory: bool) -> anyhow::Result<()> {
    let metadata = fs::metadata(path)
        .map_err(|err| anyhow::anyhow!("{field}: failed to inspect {}: {err}", path.display()))?;
    if directory && !metadata.is_dir() {
        anyhow::bail!("{field}: {} is not a directory", path.display());
    }
    if !directory && !metadata.is_file() {
        anyhow::bail!("{field}: {} is not a regular file", path.display());
    }
    Ok(())
}

fn validate_script_name(name: &str) -> anyhow::Result<()> {
    let path = Path::new(name);
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.as_bytes().contains(&0)
        || name.contains(['/', '\\'])
        || path.file_name().and_then(|part| part.to_str()) != Some(name)
    {
        anyhow::bail!("script name {name:?} must be a single non-empty filename");
    }
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Functions: Network
//--------------------------------------------------------------------------------------------------

#[cfg(feature = "net")]
fn materialize_network_patch(
    input: Option<&NetworkInput>,
    secrets: Option<&BTreeMap<String, SecretInput>>,
    violation_action: Option<&microsandbox_types::SecretViolationAction>,
) -> anyhow::Result<NetworkSpecPatch> {
    use microsandbox_network::dns::Nameserver;
    use microsandbox_network::policy::Action;
    use microsandbox_types::{PortProtocol, PublishedPortSpec};

    use crate::commands::common::parse_port_mapping;
    use crate::net_rule::parse_rule_token;

    let input = input
        .cloned()
        .map(NetworkInput::into_object)
        .unwrap_or_default();
    let tls_present = input.tls.is_some();
    let mut patch = NetworkSpecPatch::new();
    if let Some(proxy) = &input.proxy {
        let mut options = SandboxOpts::default();
        match proxy {
            ProxyInput::Url(url) => options.proxy = Some(url.clone()),
            ProxyInput::Object(object) => {
                if let Some(reference) = &object.password_store {
                    verify_store_reference(reference, "network.proxy.password_store")?;
                }
                options.proxy = Some(object.url.clone());
                options.socks4_user_id = object.user_id.clone();
                if object
                    .url
                    .get(..HTTP_PROXY_SCHEME_PREFIX.len())
                    .is_some_and(|scheme| scheme.eq_ignore_ascii_case(HTTP_PROXY_SCHEME_PREFIX))
                {
                    options.http_connect_username = object.username.clone();
                    options.http_connect_password_env = object.password_env.clone();
                    options.http_connect_password_store = object.password_store.clone();
                } else {
                    options.socks5_username = object.username.clone();
                    options.socks5_password_env = object.password_env.clone();
                    options.socks5_password_store = object.password_store.clone();
                }
            }
        }
        // Keep protocol/auth validation and deferred environment lookup identical to flags.
        // Resolution must not read a credential simply to parse/merge a configuration file.
        let proxy = options
            .build_outbound_proxy()
            .map_err(|error| anyhow::anyhow!("network.proxy: {error}"))?
            .ok_or_else(|| anyhow::anyhow!("network.proxy requires a URL"))?;
        // Network builders and persisted specs use distinct proxy types with the same
        // serialized contract, as in the SDK's existing network/spec conversion.
        patch = patch.outbound_proxy(serde_json::from_value(serde_json::to_value(proxy)?)?);
    }
    let base_policy = input.policy.map(|base| match base {
        NetworkPreset::None => NetworkPolicy::none(),
        NetworkPreset::Public => NetworkPolicy::from_profiles([NetworkProfile::Public]),
        NetworkPreset::Open => NetworkPolicy::allow_all(),
    });
    let deny_rules = input
        .deny
        .map(|values| {
            values
                .into_iter()
                .map(|destination| {
                    parse_rule_token(&format!("deny@{destination}")).map_err(anyhow::Error::from)
                })
                .collect::<anyhow::Result<Vec<_>>>()
        })
        .transpose()?;
    let allow_rules = input
        .allow
        .map(|values| {
            values
                .into_iter()
                .map(|destination| {
                    parse_rule_token(&format!("allow@{destination}")).map_err(anyhow::Error::from)
                })
                .collect::<anyhow::Result<Vec<_>>>()
        })
        .transpose()?;

    if base_policy.is_some() || deny_rules.is_some() || allow_rules.is_some() {
        let base = base_policy.unwrap_or_default();
        let allowlist = allow_rules.as_ref().is_some_and(|rules| !rules.is_empty());
        let mut rules = deny_rules.unwrap_or_default();
        rules.extend(allow_rules.unwrap_or_default());
        if !allowlist {
            rules.extend(base.rules);
        }
        let policy = NetworkPolicy {
            default_egress: if allowlist {
                Action::Deny
            } else {
                base.default_egress
            },
            default_ingress: base.default_ingress,
            rules,
        };
        let policy: microsandbox_types::NetworkPolicy =
            serde_json::from_value(serde_json::to_value(policy)?)?;
        patch = patch.policy(policy);
    }

    if let Some(ports) = input.ports {
        let mut expanded = Vec::new();
        for value in ports {
            for port in parse_port_mapping(&value)? {
                expanded.push(PublishedPortSpec {
                    host_port: port.host_port,
                    guest_port: port.guest_port,
                    protocol: match port.protocol {
                        microsandbox_network::config::PortProtocol::Udp => PortProtocol::Udp,
                        microsandbox_network::config::PortProtocol::Tcp => PortProtocol::Tcp,
                    },
                    host_bind: port.host_bind.to_string(),
                });
            }
        }
        patch = patch.ports(expanded);
    }
    if let Some(dns) = input.dns {
        let mut value = DnsConfigPatch::new();
        if let Some(enabled) = dns.rebind_protection {
            value = value.rebind_protection(enabled);
        }
        if let Some(nameservers) = dns.nameservers {
            for item in &nameservers {
                item.parse::<Nameserver>().map_err(anyhow::Error::from)?;
            }
            value = value.nameservers(nameservers);
        }
        if let Some(timeout) = dns.query_timeout {
            value = value.query_timeout_ms(parse_duration_millis(&timeout)?);
        }
        patch = patch.dns(value);
    }

    let materialized_secrets = secrets.map(materialize_secrets).transpose()?;
    if tls_present
        || materialized_secrets
            .as_ref()
            .is_some_and(|entries| !entries.is_empty())
    {
        let mut value = TlsConfigPatch::new();
        let tls = input.tls.unwrap_or_default();
        if let Some(enabled) = tls.enabled {
            value = value.enabled(enabled);
        }
        if let Some(intercepted_ports) = tls.intercepted_ports {
            if intercepted_ports.contains(&0) {
                anyhow::bail!("network.tls.intercepted_ports: port must be between 1 and 65535");
            }
            value = value.intercepted_ports(intercepted_ports);
        }
        if let Some(bypass) = tls.bypass {
            value = value.bypass(bypass);
        }
        if let Some(verify) = tls.verify_upstream {
            value = value.verify_upstream(verify);
        }
        if let Some(block) = tls.block_quic {
            value = value.block_quic_on_intercept(block);
        }
        if materialized_secrets
            .as_ref()
            .is_some_and(|entries| !entries.is_empty())
        {
            value = value.enabled(true);
        }
        patch = patch.tls(value);
    }
    if materialized_secrets.is_some() || violation_action.is_some() {
        let mut secrets = SecretsConfigPatch::new();
        if let Some(entries) = materialized_secrets {
            secrets = secrets.secrets(entries);
        }
        if let Some(action) = violation_action {
            secrets = secrets.violation_action(action.clone());
        }
        patch = patch.secrets(secrets);
    }
    if let Some(enabled) = input.strict {
        patch = patch.strict(enabled);
    }
    if let Some(enabled) = input.trust_host_cas {
        patch = patch.trust_host_cas(enabled);
    }
    if let Some(max) = input.max_tcp_connections {
        patch = patch.max_tcp_connections(max);
    }
    if let Some(max) = input.max_udp_connections {
        patch = patch.max_udp_connections(max);
    }
    if let Some(value) = input.max_inbound_tcp_connections {
        patch = patch.max_inbound_tcp_connections(value);
    }
    if let Some(size) = input.tcp_accept_queue_size {
        // Refuse here rather than at launch, where the runtime would reject the whole network.
        microsandbox_network::config::TcpAcceptQueueSize::try_from(size)?;
        patch = patch.tcp_accept_queue_size(size);
    }
    if let Some(http) = input.http {
        let mut value = HttpConfigPatch::new();
        if let Some(enabled) = http.deny_response {
            value = value.deny_response(enabled);
        }
        if let Some(format) = http.deny_response_format {
            value = value.deny_response_format(format);
        }
        if let Some(message) = http.deny_message {
            value = value.deny_message(message);
        }
        if let Some(message) = http.network_deny_message {
            value = value.network_deny_message(message);
        }
        if let Some(message) = http.secret_deny_message {
            value = value.secret_deny_message(message);
        }
        patch = patch.http(value);
    }
    Ok(patch)
}

#[cfg(feature = "net")]
fn verify_store_reference(reference: &str, field: &str) -> anyhow::Result<()> {
    HostSecretStore::verify_reference(reference)
        .map_err(|error| anyhow::anyhow!("{field}: {error}"))
}

#[cfg(feature = "net")]
fn materialize_secrets(
    input: &BTreeMap<String, SecretInput>,
) -> anyhow::Result<Vec<microsandbox_types::SecretEntry>> {
    use microsandbox::sandbox::SecretSource;
    use microsandbox_types::{HostPattern, SecretSubstitution};
    use zeroize::Zeroizing;

    let mut entries = Vec::with_capacity(input.len());
    for (name, input) in input {
        let (value, source) = match &input.value {
            Some(SecretValueInput::Literal(value))
            | Some(SecretValueInput::Object(SecretValueObject::Literal(value)))
            | Some(SecretValueInput::Object(SecretValueObject::Template(value))) => {
                (Zeroizing::new(value.clone()), None)
            }
            Some(SecretValueInput::Object(SecretValueObject::Env(env))) => {
                if !valid_env_name(env) {
                    anyhow::bail!(
                        "secrets.{name}.value.env: invalid environment variable name {env:?}"
                    );
                }
                (
                    Zeroizing::new(String::new()),
                    Some(SecretSource::Env { var: env.clone() }),
                )
            }
            Some(SecretValueInput::Object(SecretValueObject::Store(reference))) => {
                let field = format!("secrets.{name}.value.store");
                verify_store_reference(reference, &field)?;
                (
                    Zeroizing::new(String::new()),
                    Some(SecretSource::store(reference.clone())),
                )
            }
            None => (
                Zeroizing::new(String::new()),
                Some(SecretSource::Env { var: name.clone() }),
            ),
        };
        let allowed_hosts = input
            .allow
            .clone()
            .unwrap_or_default()
            .into_iter()
            .map(|host| HostPattern::parse(&host))
            .collect();
        let passthrough_hosts = input
            .passthrough
            .clone()
            .unwrap_or_default()
            .into_iter()
            .map(|host| HostPattern::parse(&host))
            .collect();
        // Defaults are applied only after all sparse layers have been merged.
        let substitution = input.substitution.clone().unwrap_or_default();
        let substitution = SecretSubstitution {
            headers: substitution.headers.unwrap_or(true),
            header_fields: substitution.header_fields.clone().unwrap_or_default(),
            query: substitution.query.unwrap_or(false),
            body: substitution.body.unwrap_or(false),
        };
        entries.push(microsandbox_types::SecretEntry {
            env_var: name.clone(),
            value,
            source,
            placeholder: input
                .placeholder
                .clone()
                .unwrap_or_else(|| microsandbox_utils::secret::default_placeholder(name)),
            allowed_hosts,
            substitution,
            passthrough_hosts,
            violation_action: input.violation_action.clone(),
            require_tls_identity: input.require_tls_identity.unwrap_or(true),
        });
    }
    Ok(entries)
}

#[cfg(feature = "net")]
fn parse_duration_millis(value: &str) -> anyhow::Result<u64> {
    let duration = crate::commands::common::parse_duration(value)?;
    u64::try_from(duration.as_millis())
        .map_err(|_| anyhow::anyhow!("duration {value:?} is too large"))
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    #[cfg(feature = "net")]
    use std::env;

    use microsandbox::sandbox::NamedVolumeMode;
    #[cfg(feature = "net")]
    use microsandbox_types::{HostPattern, SandboxSpec, SecretSource};

    use super::*;

    #[test]
    fn configured_snapshot_paths_use_the_contributing_file_directory() {
        use crate::snapshot_source::{SnapshotLaunchSource, SnapshotSourceArgs};

        let dir = tempfile::tempdir().unwrap();
        // The config loader already anchors the contributing file's directory;
        // use the real temporary root on macOS, where /var itself is a symlink.
        let config_dir = dir.path().canonicalize().unwrap().join("project");
        std::fs::create_dir(&config_dir).unwrap();
        let file = config_dir.join("launch.json");
        for spelling in [
            "backups/ready.msb",
            "./ready.msb",
            "link/../missing.msb",
            "sub\\ready.msb",
        ] {
            std::fs::write(
                &file,
                serde_json::to_vec(&serde_json::json!({
                    "image": {"snapshot": spelling}
                }))
                .unwrap(),
            )
            .unwrap();
            let resolved = resolve(
                &SandboxConfigSources::default().source(SandboxConfigKind::Root, file.clone()),
            )
            .unwrap();
            let expected = config_dir.join(spelling);
            assert_eq!(resolved.snapshot_source(), expected.to_str());
            // A later launch from another cwd must retain the selected config-relative
            // path, including unresolved symlinks and nonexistent inputs.
            let selected = SnapshotSourceArgs::default()
                .resolve(resolved.snapshot_source(), false)
                .unwrap()
                .unwrap()
                .anchor_paths(&dir.path().join("caller"))
                .unwrap();
            let SnapshotLaunchSource::Paths { paths, .. } = selected else {
                panic!("expected path")
            };
            assert_eq!(paths, [expected]);
        }
        for group in ["history", "backup.msb"] {
            std::fs::write(
                &file,
                serde_json::to_vec(&serde_json::json!({
                    "image": {"snapshot": group}
                }))
                .unwrap(),
            )
            .unwrap();
            let resolved = resolve(
                &SandboxConfigSources::default().source(SandboxConfigKind::Root, file.clone()),
            )
            .unwrap();
            assert_eq!(resolved.snapshot_source(), Some(group));
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn configured_foreign_snapshot_path_is_not_disguised_as_native_relative_path() {
        use crate::snapshot_source::SnapshotSourceArgs;

        let dir = tempfile::tempdir().unwrap();
        for spelling in [r"C:\backups\ready.msb", r"\\server\share\ready.msb"] {
            let mut image = ImageInput::Object(ImageObject {
                snapshot: Some(spelling.into()),
                ..Default::default()
            });
            absolutize_image(&mut image, dir.path());
            let ImageInput::Object(object) = image else {
                unreachable!()
            };
            assert_eq!(object.snapshot.as_deref(), Some(spelling));
            assert!(
                SnapshotSourceArgs::default()
                    .resolve(object.snapshot.as_deref(), false)
                    .unwrap()
                    .unwrap()
                    .anchor_paths(dir.path())
                    .unwrap_err()
                    .to_string()
                    .contains("Windows host")
            );
        }
    }

    #[test]
    fn network_config_tcp_aliases_reject_duplicate_names() {
        for key in ["max_connections", "max_tcp_connections"] {
            let config: NetworkConfigInput = serde_json::from_value(serde_json::json!({
                key: 0, "max_udp_connections": 7
            }))
            .unwrap();
            assert_eq!(config.max_tcp_connections, Some(0));
            assert_eq!(config.max_udp_connections, Some(7));
        }
        assert!(
            serde_json::from_value::<NetworkConfigInput>(serde_json::json!({
                "max_connections": 0, "max_tcp_connections": 64
            }))
            .is_err()
        );
    }

    #[cfg(feature = "net")]
    #[test]
    fn published_tcp_overrides_survive_cli_config_materialization() {
        let input: NetworkInput = serde_json::from_value(serde_json::json!({
            "max_inbound_tcp_connections": 0
        }))
        .unwrap();
        let mut network = microsandbox_types::NetworkSpec::default();
        materialize_network_patch(Some(&input), None, None)
            .unwrap()
            .apply_to(&mut network);
        assert_eq!(network.max_inbound_tcp_connections, Some(0));
    }

    #[cfg(feature = "net")]
    #[test]
    fn file_proxy_supports_protocols_and_keeps_credentials_unresolved() {
        for value in [
            serde_json::json!("http://127.0.0.1:18080"),
            serde_json::json!({"url":"http://127.0.0.1:18080", "username":"guest",
                              "password_env":"MSB_CONFIG_HTTP_PROXY_UNREAD_ENV"}),
            serde_json::json!({"url":"http://127.0.0.1:18080", "username":"guest",
                              "password_store":"proxy/http-pass"}),
            serde_json::json!({"url":"socks4://127.0.0.1:1080", "user_id":"guest"}),
            serde_json::json!({"url":"socks5://127.0.0.1:1080", "username":"guest",
                              "password_env":"MSB_CONFIG_PROXY_UNREAD_ENV"}),
            serde_json::json!({"url":"socks5://127.0.0.1:1080", "username":"guest",
                              "password_store":"proxy/socks5-pass"}),
        ] {
            let input: NetworkInput =
                serde_json::from_value(serde_json::json!({"proxy":value})).unwrap();
            let mut network = microsandbox_types::NetworkSpec::default();
            materialize_network_patch(Some(&input), None, None)
                .unwrap()
                .apply_to(&mut network);
            let proxy = serde_json::to_value(network.outbound_proxy.unwrap()).unwrap();
            match proxy["protocol"].as_str().unwrap() {
                "http_connect" => {
                    if let Some(credentials) = proxy["credentials"].as_object() {
                        assert_eq!(credentials["username"], "guest");
                        match credentials["password"]["kind"].as_str().unwrap() {
                            "env" => assert_eq!(
                                credentials["password"]["var"],
                                "MSB_CONFIG_HTTP_PROXY_UNREAD_ENV"
                            ),
                            "store" => {
                                assert_eq!(credentials["password"]["reference"], "proxy/http-pass")
                            }
                            other => panic!("unexpected password kind {other}"),
                        }
                    }
                }
                "socks4" => assert_eq!(proxy["user_id"], "guest"),
                "socks5" => {
                    assert_eq!(proxy["credentials"]["username"], "guest");
                    match proxy["credentials"]["password"]["kind"].as_str().unwrap() {
                        "env" => assert_eq!(
                            proxy["credentials"]["password"]["var"],
                            "MSB_CONFIG_PROXY_UNREAD_ENV"
                        ),
                        "store" => assert_eq!(
                            proxy["credentials"]["password"]["reference"],
                            "proxy/socks5-pass"
                        ),
                        other => panic!("unexpected password kind {other}"),
                    }
                }
                other => panic!("unexpected protocol {other}"),
            }
        }
    }

    #[cfg(feature = "net")]
    #[test]
    fn file_proxy_replacement_does_not_inherit_lower_credentials() {
        let mut lower: NetworkInput = serde_json::from_value(serde_json::json!({
            "proxy":{"url":"socks5://127.0.0.1:1080", "username":"old",
                     "password_env":"OLD_PROXY_PASSWORD"},
            "dns":{"rebind_protection":false}
        }))
        .unwrap();
        let higher: NetworkInput = serde_json::from_value(serde_json::json!({
            "proxy":"socks5://127.0.0.1:2080"
        }))
        .unwrap();
        merge_network(&mut lower, higher);
        let mut network = microsandbox_types::NetworkSpec::default();
        materialize_network_patch(Some(&lower), None, None)
            .unwrap()
            .apply_to(&mut network);
        let proxy = serde_json::to_value(network.outbound_proxy.unwrap()).unwrap();
        assert_eq!(proxy["address"], "127.0.0.1:2080");
        assert!(proxy["credentials"].is_null());
        assert!(!network.dns.unwrap().rebind_protection);
    }

    #[cfg(feature = "net")]
    #[test]
    fn file_proxy_rejects_incomplete_or_mismatched_authentication() {
        for value in [
            serde_json::json!({"url":"socks5://127.0.0.1:1080", "username":"guest"}),
            serde_json::json!({"url":"socks5://127.0.0.1:1080", "password_env":"PASS"}),
            serde_json::json!({"url":"socks5://127.0.0.1:1080", "password_store":"proxy/pass"}),
            serde_json::json!({"url":"socks5://127.0.0.1:1080", "username":"guest", "password_env":"PASS", "password_store":"proxy/pass"}),
            serde_json::json!({"url":"socks5://127.0.0.1:1080", "username":"guest", "password_store":""}),
            serde_json::json!({"url":"socks5://127.0.0.1:1080", "username":"guest", "password_store":"msb-managed/internal"}),
            serde_json::json!({"url":"http://127.0.0.1:18080", "username":"guest"}),
            serde_json::json!({"url":"http://127.0.0.1:18080", "password_store":"proxy/pass"}),
            serde_json::json!({"url":"http://127.0.0.1:18080", "username":"guest", "password_env":"PASS", "password_store":"proxy/pass"}),
            serde_json::json!({"url":"http://127.0.0.1:18080", "username":"guest", "password_store":"msb-managed/internal"}),
            serde_json::json!({"url":"socks4://127.0.0.1:1080", "username":"guest", "password_env":"PASS"}),
            serde_json::json!({"url":"socks4://127.0.0.1:1080", "username":"guest", "password_store":"proxy/pass"}),
            serde_json::json!({"url":"http://127.0.0.1:1080", "user_id":"guest"}),
            serde_json::json!({"url":"socks5://127.0.0.1:1080", "user_id":"guest"}),
            serde_json::json!("invalid-proxy"),
        ] {
            let input: NetworkInput =
                serde_json::from_value(serde_json::json!({"proxy":value})).unwrap();
            let error = materialize_network_patch(Some(&input), None, None).unwrap_err();
            assert!(error.to_string().contains("network.proxy"));
        }
        // Literal password fields and partial credential-only replacements are not part of
        // this file contract; environment references use the existing destination resolver.
        for value in [
            serde_json::json!({"url":"socks5://127.0.0.1:1080", "password":"literal"}),
            serde_json::json!({"username":"guest", "password_env":"PASS"}),
        ] {
            assert!(
                serde_json::from_value::<NetworkInput>(serde_json::json!({"proxy":value})).is_err()
            );
        }
    }

    #[cfg(feature = "net")]
    #[test]
    fn network_config_tcp_accept_queue_size_is_validated_before_launch() {
        let input = |value: u32| -> NetworkInput {
            serde_json::from_value(serde_json::json!({ "tcp_accept_queue_size": value })).unwrap()
        };
        let mut network = microsandbox_types::NetworkSpec::default();
        materialize_network_patch(Some(&input(4096)), None, None)
            .unwrap()
            .apply_to(&mut network);
        assert_eq!(network.tcp_accept_queue_size, Some(4096));

        for invalid in [0, 2_147_483_648] {
            let error = materialize_network_patch(Some(&input(invalid)), None, None).unwrap_err();
            assert!(
                error.to_string().contains("TCP accept queue size"),
                "{invalid}: {error}"
            );
        }
    }

    #[cfg(feature = "net")]
    #[tokio::test]
    async fn published_port_ranges_lower_from_yaml_and_cli() {
        let dir = tempfile::tempdir().unwrap();
        let root = write_config(
            dir.path(),
            "ports.yaml",
            r#"
image: alpine
ports: ["8000-8002:80-82"]
network:
  policy: open
  ports: ["0.0.0.0:10240-11264:10240-11264/udp"]
"#,
        );
        let sources = SandboxConfigSources::default().source(SandboxConfigKind::Root, root);
        let resolved = resolve(&sources).unwrap();
        let builder = resolved.apply(SandboxBuilder::new("port-ranges")).unwrap();
        let opts = crate::commands::common::SandboxOpts {
            port: vec!["[::1]:9000-9001:90-91/tcp".to_owned()],
            ..Default::default()
        };
        let builder =
            crate::commands::common::apply_sandbox_opts_after_config(builder, &opts).unwrap();
        let config = resolved
            .image(None, None)
            .unwrap()
            .apply(builder)
            .unwrap()
            .build()
            .await
            .unwrap();
        let ports = &config.spec.network.ports;
        assert_eq!(ports.len(), 1030);
        for (offset, port) in ports[..1025].iter().enumerate() {
            assert_eq!(port.host_port, 10240 + offset as u16);
            assert_eq!(port.guest_port, 10240 + offset as u16);
            assert_eq!(port.host_bind, "0.0.0.0");
            assert_eq!(port.protocol, microsandbox_types::PortProtocol::Udp);
        }
        for (offset, port) in ports[1025..1028].iter().enumerate() {
            assert_eq!(port.host_port, 8000 + offset as u16);
            assert_eq!(port.guest_port, 80 + offset as u16);
            assert_eq!(port.host_bind, "127.0.0.1");
            assert_eq!(port.protocol, microsandbox_types::PortProtocol::Tcp);
        }
        for (offset, port) in ports[1028..].iter().enumerate() {
            assert_eq!(port.host_port, 9000 + offset as u16);
            assert_eq!(port.guest_port, 90 + offset as u16);
            assert_eq!(port.host_bind, "::1");
            assert_eq!(port.protocol, microsandbox_types::PortProtocol::Tcp);
        }
    }

    #[cfg(feature = "net")]
    #[tokio::test]
    async fn published_port_overlaps_are_rejected_after_layering() {
        use microsandbox::{Context, LocalContext};

        use crate::commands::common::apply_sandbox_opts_after_config;

        let dir = tempfile::tempdir().unwrap();
        let local = LocalContext::builder()
            .home(dir.path().join("home"))
            .config_path(dir.path().join("config.json"))
            .build()
            .unwrap();

        for (fields, cli_port, conflict) in [
            (
                "ports: ['8000:80']\nnetwork: {ports: ['8001:90']}",
                None,
                None,
            ),
            ("ports: ['8000:80', '8000:90/udp']", None, None),
            (
                "ports: ['127.0.0.1:8000:80', '127.0.0.2:8000:90']",
                None,
                None,
            ),
            ("ports: ['0:80', '0:90']", None, None),
            (
                "ports: ['8000:80']\nnetwork: {ports: ['8000:90']}",
                None,
                Some("127.0.0.1:8000:80/tcp overlaps 127.0.0.1:8000:90/tcp"),
            ),
            (
                "ports: ['8000:80', '8000:90']",
                None,
                Some("127.0.0.1:8000:90/tcp overlaps 127.0.0.1:8000:80/tcp"),
            ),
            (
                "ports: ['8000-8002:80-82', '8001:90']",
                None,
                Some("127.0.0.1:8001:90/tcp overlaps 127.0.0.1:8001:81/tcp"),
            ),
            (
                "ports: ['8000:80']",
                Some("8000:90"),
                Some("127.0.0.1:8000:90/tcp overlaps 127.0.0.1:8000:80/tcp"),
            ),
            (
                "ports: ['0.0.0.0:8000:80', '127.0.0.1:8000:90']",
                None,
                Some("127.0.0.1:8000:90/tcp overlaps 0.0.0.0:8000:80/tcp"),
            ),
        ] {
            let contents = format!("image: alpine\n{fields}\n");
            let root = write_config(dir.path(), "ports.yaml", &contents);
            let sources = SandboxConfigSources::default().source(SandboxConfigKind::Root, root);
            let resolved = resolve(&sources).unwrap();
            let builder = resolved.apply(local.sandboxes().builder("ports")).unwrap();
            let opts = SandboxOpts {
                port: cli_port.into_iter().map(str::to_owned).collect(),
                ..Default::default()
            };
            let builder = apply_sandbox_opts_after_config(builder, &opts).unwrap();

            let result = builder.build().await;

            if let Some(conflict) = conflict {
                let error = result.expect_err(fields);
                assert!(error.to_string().contains(conflict), "{fields}: {error}");
            } else {
                assert_eq!(result.unwrap().spec.network.ports.len(), 2, "{fields}");
            }
        }
    }

    #[cfg(feature = "net")]
    #[test]
    fn published_port_ranges_reject_invalid_yaml() {
        let dir = tempfile::tempdir().unwrap();
        for (spec, expected) in [
            ("8000-8002:80-81", "equal lengths"),
            ("8000-8002:82-80/udp", "guest port range is reversed"),
        ] {
            for contents in [
                format!("network:\n  ports: [\"{spec}\"]\n"),
                format!("ports: [\"{spec}\"]\n"),
            ] {
                let root = write_config(dir.path(), "ports.yaml", &contents);
                let sources = SandboxConfigSources::default().source(SandboxConfigKind::Root, root);
                let error = resolve(&sources).unwrap_err();
                assert!(error.to_string().contains(expected), "{error}");
            }
        }
    }

    fn write_config(dir: &Path, name: &str, contents: &str) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, contents).unwrap();
        path
    }

    #[test]
    fn layered_cli_sources_cover_every_atomic_input_field() {
        let dir = tempfile::tempdir().unwrap();
        write_config(dir.path(), "lower-patches.yaml", "patches: []\n");
        write_config(dir.path(), "higher-patches.yaml", "patches: []\n");
        let base = write_config(
            dir.path(),
            "base.yaml",
            r#"
image: "alpine"
pull_policy: missing
registry: { username: lower, password_env: PATH }
cpus: 1
memory: "1G"
max_duration: "1m"
idle_timeout: "2m"
rlimits: [{ resource: nofile, soft: 1, hard: 2 }]
workdir: "/lower"
shell: "/bin/sh"
user: "lower"
hostname: "lower"
guest_clock: sync
events:
  record: [network]
security: default
entrypoint: ["lower-entrypoint"]
cmd: ["lower-command"]
env: { INHERITED: lower }
labels: { inherited: lower }
init:
  cmd: auto
  args: [lower]
  env: { INHERITED: lower }
mounts: ["./lower:/lower"]
patch_files: ["./lower-patches.yaml"]
patches:
  - text: { path: "/lower", content: lower }
scripts: { inherited: "echo lower" }
"#,
        );
        let resources = write_config(
            dir.path(),
            "resources.yaml",
            r#"
cpus: 2
memory: "2G"
max_duration: "3m"
idle_timeout: "4m"
rlimits: [{ resource: nproc, soft: 3, hard: 4 }]
"#,
        );
        let runtime = write_config(
            dir.path(),
            "runtime.yaml",
            r#"
workdir: "/higher"
shell: "/bin/bash"
user: "higher"
hostname: "higher"
guest_clock: "off"
events:
  record: []
security: restricted
entrypoint: ["higher-entrypoint"]
cmd: ["higher-command"]
"#,
        );
        let filesystem = write_config(
            dir.path(),
            "filesystem.yaml",
            r#"
mounts: ["./higher:/higher"]
patch_files: ["./higher-patches.yaml"]
patches:
  - text: { path: "/higher", content: higher }
"#,
        );
        let identity = write_config(
            dir.path(),
            "identity.yaml",
            r#"
image: "python:3.12"
pull_policy: always
registry: { username: higher, password_env: PATH }
events: {}
"#,
        );

        let resolved = resolve(
            &SandboxConfigSources::default()
                .source(SandboxConfigKind::Root, base)
                .source(SandboxConfigKind::Resources, resources)
                .source(SandboxConfigKind::Runtime, runtime)
                .source(SandboxConfigKind::Filesystem, filesystem)
                .source(SandboxConfigKind::Root, identity),
        )
        .unwrap();
        assert!(matches!(
            resolved.image(None, None).unwrap(),
            ResolvedImage::Image(ref value) if value == "python:3.12"
        ));
        assert!(matches!(
            resolved.registry_auth().unwrap(),
            Some(RegistryAuth::Basic { ref username, .. }) if username == "higher"
        ));

        // Keep this destructuring exhaustive so adding a CLI input field requires assigning it a
        // precedence test instead of silently accepting the macro's default strategy.
        let SandboxConfigInput {
            image,
            pull_policy,
            registry,
            cpus,
            max_cpus,
            memory,
            max_memory,
            max_duration,
            idle_timeout,
            rlimits,
            workdir,
            shell,
            user,
            hostname,
            guest_clock,
            events,
            security,
            entrypoint,
            cmd,
            env,
            labels,
            init,
            mounts,
            patch_files,
            patches,
            network,
            secrets,
            secret_violation_action,
            scripts,
            ports,
            vsock,
        } = resolved.input;

        assert!(matches!(image, Some(ImageInput::String(value)) if value == "python:3.12"));
        assert!(matches!(pull_policy, Some(PullPolicyInput::Always)));
        let registry = registry.unwrap();
        assert_eq!(registry.username.as_deref(), Some("higher"));
        assert_eq!(registry.password_env.as_deref(), Some("PATH"));
        assert_eq!(events.unwrap().record, Some(vec![]));
        assert_eq!(cpus, Some(2));
        assert!(max_cpus.is_none());
        assert_eq!(memory.as_deref(), Some("2G"));
        assert!(max_memory.is_none());
        assert_eq!(max_duration.as_deref(), Some("3m"));
        assert_eq!(idle_timeout.as_deref(), Some("4m"));
        let rlimits = rlimits.unwrap();
        assert_eq!(rlimits.len(), 1);
        assert_eq!(rlimits[0].resource, "nproc");
        assert_eq!(rlimits[0].soft, 3);
        assert_eq!(rlimits[0].hard, Some(4));
        assert_eq!(workdir.as_deref(), Some("/higher"));
        assert_eq!(shell.as_deref(), Some("/bin/bash"));
        assert_eq!(user.as_deref(), Some("higher"));
        assert_eq!(hostname.as_deref(), Some("higher"));
        assert_eq!(guest_clock, Some(GuestClockPolicy::Off));
        assert!(matches!(security, Some(SecurityInput::Restricted)));
        assert_eq!(entrypoint.as_deref().unwrap(), ["higher-entrypoint"]);
        assert_eq!(cmd.as_deref().unwrap(), ["higher-command"]);
        assert_eq!(env.unwrap()["INHERITED"], "lower");
        assert_eq!(labels.unwrap()["inherited"], "lower");
        let init = init.unwrap();
        assert_eq!(init.cmd.as_deref(), Some("auto"));
        assert_eq!(init.args.as_deref().unwrap(), ["lower"]);
        assert_eq!(init.env.unwrap()["INHERITED"], "lower");

        let canonical_dir = fs::canonicalize(dir.path()).unwrap();
        let mounts = mounts.unwrap();
        assert_eq!(mounts.len(), 1);
        assert!(matches!(
            &mounts[0],
            MountInput::String(value)
                if value == &format!("{}:/higher", canonical_dir.join("./higher").display())
        ));
        assert_eq!(
            patch_files.unwrap(),
            [canonical_dir.join("./higher-patches.yaml")]
        );
        let patches = patches.unwrap();
        assert_eq!(patches.len(), 1);
        assert!(matches!(
            &patches[0],
            PatchInput::Text(value) if value.path == "/higher" && value.content == "higher"
        ));
        assert!(network.is_none());
        assert!(secrets.is_none());
        assert!(secret_violation_action.is_none());
        assert_eq!(scripts.unwrap()["inherited"], "echo lower");
        assert!(ports.is_none());
        assert!(vsock.is_none());
    }

    #[test]
    fn layered_cli_sources_merge_every_annotated_input_field() {
        let dir = tempfile::tempdir().unwrap();
        let base = write_config(
            dir.path(),
            "base.yaml",
            r#"
image: alpine
env: { KEEP: lower, CHANGE: lower }
labels: { keep: lower, change: lower }
init:
  cmd: auto
  args: [lower]
  env: { KEEP: lower, CHANGE: lower }
scripts: { keep: "echo lower", change: "echo lower" }
"#,
        );
        let runtime = write_config(
            dir.path(),
            "runtime.yaml",
            r#"
env: { CHANGE: higher, ADD: higher }
labels: { change: higher, add: higher }
init:
  args: [higher]
  env: { CHANGE: higher, ADD: higher }
"#,
        );
        let scripts = write_config(
            dir.path(),
            "scripts.yaml",
            r#"
change: "echo higher"
add: "echo higher"
"#,
        );

        let resolved = resolve(
            &SandboxConfigSources::default()
                .source(SandboxConfigKind::Root, base)
                .source(SandboxConfigKind::Runtime, runtime)
                .source(SandboxConfigKind::Scripts, scripts),
        )
        .unwrap();
        let input = resolved.input;

        let env = input.env.unwrap();
        assert_eq!(env["KEEP"], "lower");
        assert_eq!(env["CHANGE"], "higher");
        assert_eq!(env["ADD"], "higher");
        let labels = input.labels.unwrap();
        assert_eq!(labels["keep"], "lower");
        assert_eq!(labels["change"], "higher");
        assert_eq!(labels["add"], "higher");
        let init = input.init.unwrap();
        assert_eq!(init.cmd.as_deref(), Some("auto"));
        assert_eq!(init.args.as_deref().unwrap(), ["higher"]);
        let init_env = init.env.unwrap();
        assert_eq!(init_env["KEEP"], "lower");
        assert_eq!(init_env["CHANGE"], "higher");
        assert_eq!(init_env["ADD"], "higher");
        let scripts = input.scripts.unwrap();
        assert_eq!(scripts["keep"], "echo lower");
        assert_eq!(scripts["change"], "echo higher");
        assert_eq!(scripts["add"], "echo higher");
    }

    #[cfg(feature = "net")]
    #[test]
    fn layered_cli_sources_cover_custom_network_and_secret_merge_rules() {
        let dir = tempfile::tempdir().unwrap();
        let base = write_config(
            dir.path(),
            "base.yaml",
            r#"
image: alpine
network:
  policy: open
  allow: ["lower.example.com"]
  deny: ["192.0.2.1"]
  ports: ["7000:7000"]
  dns:
    rebind_protection: false
    nameservers: ["8.8.8.8"]
    query_timeout: "5s"
  tls:
    enabled: true
    bypass: ["lower.example.com"]
    verify_upstream: false
    block_quic: true
  trust_host_cas: true
  max_tcp_connections: 10
secrets:
  TOKEN:
    value: lower
    allow: ["lower.example.com"]
    substitution:
      headers: false
    require_tls_identity: false
  KEEP:
    value: keep
    allow: ["keep.example.com"]
"#,
        );
        let network = write_config(
            dir.path(),
            "network.yaml",
            r#"
allow: ["higher.example.com"]
ports: ["8000:8000"]
dns:
  nameservers: ["1.1.1.1"]
tls:
  bypass: ["higher.example.com"]
strict: true
trust_host_cas: false
max_tcp_connections: 20
"#,
        );
        let ports = write_config(dir.path(), "ports.yaml", "ports: [\"9000:9000\"]\n");
        let secrets = write_config(
            dir.path(),
            "secrets.yaml",
            r#"
TOKEN:
  value: "${PATH}"
  substitution:
    query: true
ADD:
  value: add
  allow: ["add.example.com"]
"#,
        );

        let resolved = resolve(
            &SandboxConfigSources::default()
                .source(SandboxConfigKind::Root, base)
                .source(SandboxConfigKind::Network, network)
                .source(SandboxConfigKind::Root, ports)
                .source(SandboxConfigKind::Secrets, secrets),
        )
        .unwrap();
        let input = resolved.input;

        assert!(input.ports.is_none());
        let network = input.network.unwrap().into_object();
        assert!(network.policy.is_none());
        assert_eq!(network.allow.as_deref().unwrap(), ["higher.example.com"]);
        assert!(network.deny.is_none());
        assert_eq!(network.ports.as_deref().unwrap(), ["9000:9000"]);
        let dns = network.dns.unwrap();
        assert_eq!(dns.rebind_protection, Some(false));
        assert_eq!(dns.nameservers.as_deref().unwrap(), ["1.1.1.1"]);
        assert_eq!(dns.query_timeout.as_deref(), Some("5s"));
        let tls = network.tls.unwrap();
        assert_eq!(tls.enabled, Some(true));
        assert_eq!(tls.bypass.as_deref().unwrap(), ["higher.example.com"]);
        assert_eq!(tls.verify_upstream, Some(false));
        assert_eq!(tls.block_quic, Some(true));
        assert_eq!(network.strict, Some(true));
        assert_eq!(network.trust_host_cas, Some(false));
        assert_eq!(network.max_tcp_connections, Some(20));

        let secrets = input.secrets.unwrap();
        let token = &secrets["TOKEN"];
        assert!(matches!(
            token.value,
            Some(SecretValueInput::Object(SecretValueObject::Env(ref env))) if env == "PATH"
        ));
        assert_eq!(token.allow.as_deref().unwrap(), ["lower.example.com"]);
        let substitution = token.substitution.as_ref().unwrap();
        assert_eq!(substitution.headers, Some(false));
        assert_eq!(substitution.query, Some(true));
        assert_eq!(token.require_tls_identity, Some(false));
        assert!(matches!(
            secrets["KEEP"].value,
            Some(SecretValueInput::Literal(ref value)) if value == "keep"
        ));
        assert!(matches!(
            secrets["ADD"].value,
            Some(SecretValueInput::Literal(ref value)) if value == "add"
        ));
    }

    #[test]
    fn scoped_files_replace_network_policy_and_merge_sibling_fields() {
        let dir = tempfile::tempdir().unwrap();
        let root = write_config(
            dir.path(),
            "base.yaml",
            r#"
image: "python:3.12"
memory: "1G"
env:
  KEEP: "root"
  CHANGE: "root"
network:
  allow: ["root.example.com"]
  deny: ["192.0.2.1"]
  dns:
    rebind_protection: true
"#,
        );
        let runtime = write_config(
            dir.path(),
            "runtime.yaml",
            r#"
env:
  CHANGE: "scoped"
  ADD: "scoped"
"#,
        );
        let network = write_config(
            dir.path(),
            "network.yaml",
            r#"
allow: ["scoped.example.com"]
"#,
        );
        let sources = SandboxConfigSources::default()
            .source(SandboxConfigKind::Root, root)
            .source(SandboxConfigKind::Runtime, runtime)
            .source(SandboxConfigKind::Network, network);

        let resolved = resolve(&sources);
        // The same input must fail explicitly without networking, not drop its policy.
        if !cfg!(feature = "net") {
            assert!(
                resolved
                    .unwrap_err()
                    .to_string()
                    .contains("networking enabled")
            );
            return;
        }
        let resolved = resolved.unwrap();
        let env = resolved.input.env.unwrap();
        assert_eq!(env.get("KEEP").map(String::as_str), Some("root"));
        assert_eq!(env.get("CHANGE").map(String::as_str), Some("scoped"));
        assert_eq!(env.get("ADD").map(String::as_str), Some("scoped"));

        let network = resolved.input.network.unwrap().into_object();
        assert_eq!(
            network.allow.as_deref(),
            Some(["scoped.example.com".to_string()].as_slice())
        );
        assert!(network.deny.is_none());
        assert_eq!(
            network.dns.as_ref().and_then(|dns| dns.rebind_protection),
            Some(true)
        );
    }

    #[test]
    fn repeated_root_and_scoped_sources_overlay_in_supplied_order() {
        let dir = tempfile::tempdir().unwrap();
        let base = write_config(dir.path(), "base.yaml", "image: alpine\nmemory: 1G\n");
        let standard = write_config(dir.path(), "standard.yaml", "memory: 2G\n");
        let project = write_config(dir.path(), "project.yaml", "memory: 3G\n");
        let large = write_config(dir.path(), "large.yaml", "memory: 4G\n");

        let resolved = resolve(
            &SandboxConfigSources::default()
                .source(SandboxConfigKind::Root, base.clone())
                .source(SandboxConfigKind::Resources, standard.clone())
                .source(SandboxConfigKind::Root, project.clone())
                .source(SandboxConfigKind::Resources, large.clone()),
        )
        .unwrap();
        assert_eq!(resolved.input.memory.as_deref(), Some("4G"));
        assert!(matches!(
            resolved.image(None, None).unwrap(),
            ResolvedImage::Image(ref value) if value == "alpine"
        ));

        let reordered = resolve(
            &SandboxConfigSources::default()
                .source(SandboxConfigKind::Root, base)
                .source(SandboxConfigKind::Resources, standard)
                .source(SandboxConfigKind::Resources, large)
                .source(SandboxConfigKind::Root, project),
        )
        .unwrap();
        assert_eq!(reordered.input.memory.as_deref(), Some("3G"));
    }

    #[tokio::test]
    async fn nested_required_fields_can_be_completed_by_a_scoped_patch() {
        let dir = tempfile::tempdir().unwrap();
        let root = write_config(
            dir.path(),
            "base.yaml",
            "image: alpine\ninit:\n  args: [--unit=test.target]\n",
        );
        let runtime = write_config(dir.path(), "runtime.yaml", "init:\n  cmd: auto\n");
        let resolved = resolve(
            &SandboxConfigSources::default()
                .source(SandboxConfigKind::Root, root)
                .source(SandboxConfigKind::Runtime, runtime),
        )
        .unwrap();

        let config = resolved
            .apply(SandboxBuilder::new("completed-init"))
            .unwrap()
            .build()
            .await
            .unwrap();
        let init = config.spec.init.unwrap();
        assert_eq!(init.cmd, "auto");
        assert_eq!(init.args, ["--unit=test.target"]);
    }

    #[test]
    fn unresolved_nested_required_fields_fail_during_resolution() {
        let dir = tempfile::tempdir().unwrap();
        let root = write_config(
            dir.path(),
            "base.yaml",
            "image: alpine\ninit:\n  args: [--unit=test.target]\n",
        );
        let error = resolve(&SandboxConfigSources::default().source(SandboxConfigKind::Root, root))
            .unwrap_err();
        assert!(error.to_string().contains("init.cmd is required"));
    }

    #[test]
    fn paths_are_relative_to_the_contributing_file() {
        let dir = tempfile::tempdir().unwrap();
        let config_dir = dir.path().join("config");
        fs::create_dir(&config_dir).unwrap();
        fs::write(config_dir.join("patch.yaml"), "patches: []\n").unwrap();
        fs::write(config_dir.join("app.toml"), "[app]\n").unwrap();
        let root = write_config(
            &config_dir,
            "agent.yaml",
            r#"
image: { bind: "./rootfs" }
mounts:
  - "src:/app"
patch_files: ["./patch.yaml"]
patches:
  - copy_file: { src: "./app.toml", dst: "/etc/app.toml" }
"#,
        );
        let config_base = config_base(&root).unwrap();
        let sources = SandboxConfigSources::default().source(SandboxConfigKind::Root, root);

        let resolved = resolve(&sources).unwrap();
        let ImageInput::Object(image) = resolved.input.image.unwrap() else {
            panic!("expected object image")
        };
        assert_eq!(image.bind.unwrap(), config_base.join("./rootfs"));
        assert_eq!(
            resolved.input.patch_files.unwrap(),
            vec![config_base.join("./patch.yaml")]
        );
        let MountInput::String(mount) = &resolved.input.mounts.unwrap()[0] else {
            panic!("expected string mount")
        };
        assert_eq!(
            mount,
            &format!("{}:/app", config_base.join("src").display())
        );
        let PatchInput::CopyFile(copy) = &resolved.input.patches.unwrap()[0] else {
            panic!("expected copy-file patch")
        };
        assert_eq!(copy.src, config_base.join("./app.toml"));
    }

    #[test]
    fn create_resolution_rejects_empty_bind_sources() {
        let dir = tempfile::tempdir().unwrap();
        let file = write_config(
            dir.path(),
            "Sandboxfile",
            "image: alpine\nmounts: [{bind: '', target: /x}]\n",
        );
        let sources = SandboxConfigSources::default().source(SandboxConfigKind::Root, file);

        let error = resolve(&sources).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("volume source must not be empty")
        );

        let scoped_dir = dir.path().join("scoped");
        fs::create_dir(&scoped_dir).unwrap();
        let scoped = write_config(
            &scoped_dir,
            "filesystem.yaml",
            "mounts: [{bind: '.', target: /x}]\n",
        );
        let expected_host = config_base(&scoped).unwrap().join(".");
        let resolved = resolve(&sources.source(SandboxConfigKind::Filesystem, scoped)).unwrap();
        let mounts = resolved.config_patch.mounts.unwrap();
        let [VolumeMount::Bind { host, guest, .. }] = mounts.as_slice() else {
            panic!("expected one bind mount, got {mounts:?}");
        };
        assert_eq!(host, &expected_host);
        assert_eq!(guest, "/x");
    }

    #[test]
    fn yaml_string_mounts_share_the_full_bind_option_grammar() {
        let bind = materialize_mount(&MountInput::String(
            "/host:/workspace:ro,noexec,nosuid,nodev,stat-virt=relaxed,host-perms=mirror,quota=64M,uid=1000,gid=1001"
                .to_string(),
        ))
        .unwrap();

        match bind {
            VolumeMount::Bind {
                host,
                guest,
                options,
                stat_virtualization,
                host_permissions,
                quota_mib,
                ..
            } => {
                assert_eq!(host, PathBuf::from("/host"));
                assert_eq!(guest, "/workspace");
                assert!(options.readonly);
                assert!(options.noexec);
                assert!(options.nosuid);
                assert!(options.nodev);
                assert_eq!(options.override_uid, Some(1000));
                assert_eq!(options.override_gid, Some(1001));
                assert_eq!(stat_virtualization, StatVirtualization::Relaxed);
                assert_eq!(host_permissions, HostPermissions::Mirror);
                assert_eq!(quota_mib, Some(64));
            }
            other => panic!("expected bind mount, got {other:?}"),
        }
    }

    #[test]
    fn yaml_object_mounts_accept_paired_owner_and_reject_invalid_uses() {
        let dir = tempfile::tempdir().unwrap();
        let valid = write_config(
            dir.path(),
            "valid-owner.yaml",
            r#"
image: alpine
mounts:
  - bind: "./workspace"
    target: "/workspace"
    uid: 1000
    gid: 1001
  - named: cache
    target: "/cache"
    uid: 2000
    gid: 2001
"#,
        );
        let patch = load_root(&valid).unwrap();
        let mounts = patch.mounts.unwrap();
        let mount = materialize_mount(&mounts[0]).unwrap();
        match mount {
            VolumeMount::Bind { options, .. } => {
                assert_eq!(options.override_uid, Some(1000));
                assert_eq!(options.override_gid, Some(1001));
            }
            other => panic!("expected bind mount, got {other:?}"),
        }
        let mount = materialize_mount(&mounts[1]).unwrap();
        match mount {
            VolumeMount::Named { options, .. } => {
                assert_eq!(options.override_uid, Some(2000));
                assert_eq!(options.override_gid, Some(2001));
            }
            other => panic!("expected named mount, got {other:?}"),
        }

        let partial = write_config(
            dir.path(),
            "partial-owner.yaml",
            "image: alpine\nmounts:\n  - bind: ./workspace\n    target: /workspace\n    uid: 1000\n",
        );
        let error =
            resolve(&SandboxConfigSources::default().source(SandboxConfigKind::Root, partial))
                .unwrap_err()
                .to_string();
        assert!(error.contains("mount.uid and mount.gid must be specified together"));

        let tmpfs = write_config(
            dir.path(),
            "tmpfs-owner.yaml",
            "image: alpine\nmounts:\n  - tmpfs: {}\n    target: /tmp\n    uid: 1000\n    gid: 1000\n",
        );
        let error =
            resolve(&SandboxConfigSources::default().source(SandboxConfigKind::Root, tmpfs))
                .unwrap_err()
                .to_string();
        assert!(error.contains("only valid for bind or named mounts"));
    }

    #[test]
    fn yaml_named_mounts_accept_creation_storage_options() {
        let dir = tempfile::tempdir().unwrap();
        let config = write_config(
            dir.path(),
            "volumes.yaml",
            r#"
image: alpine
mounts:
  - named: docker-data
    target: "/var/lib/docker"
    create: ensure-exists
    kind: disk
    size: "20G"
  - named: cache
    target: "/cache"
    create: create
    kind: dir
    quota: "64M"
"#,
        );
        let mounts = load_root(&config).unwrap().mounts.unwrap();

        let VolumeMount::Named {
            create: Some(disk), ..
        } = materialize_mount(&mounts[0]).unwrap()
        else {
            panic!("expected a named mount with creation settings");
        };
        assert_eq!(disk.mode(), NamedVolumeMode::EnsureExists);
        assert_eq!(disk.kind(), VolumeKind::Disk);
        assert_eq!(disk.capacity_mib(), Some(20 * 1024));
        assert_eq!(disk.quota_mib(), None);

        let VolumeMount::Named {
            create: Some(directory),
            ..
        } = materialize_mount(&mounts[1]).unwrap()
        else {
            panic!("expected a named mount with creation settings");
        };
        assert_eq!(directory.mode(), NamedVolumeMode::Create);
        assert_eq!(directory.kind(), VolumeKind::Directory);
        assert_eq!(directory.capacity_mib(), None);
        assert_eq!(directory.quota_mib(), Some(64));
    }

    #[test]
    fn yaml_mounts_reject_storage_options_that_cannot_apply() {
        let dir = tempfile::tempdir().unwrap();
        let cases = [
            (
                "bind: ./data\n    kind: dir",
                "only valid for a named mount",
            ),
            ("tmpfs: {}\n    size: 1G", "only valid for a named mount"),
            (
                "named: data\n    kind: disk\n    size: 1G",
                "require mount.create",
            ),
            (
                "named: data\n    create: existing\n    quota: 1G",
                "require mount.create",
            ),
            (
                "named: data\n    create: ensure-exists\n    size: 1G",
                "mount.size requires mount.kind",
            ),
            (
                "named: data\n    create: ensure-exists\n    kind: disk",
                "requires mount.size",
            ),
            (
                "named: data\n    create: ensure-exists\n    kind: disk\n    size: 1G\n    quota: 1G",
                "does not support mount.quota",
            ),
            (
                "named: data\n    create: ensure-exists\n    kind: disk\n    size: 1G\n    host_permissions: mirror",
                "does not support mount.stat_virtualization",
            ),
            (
                "named: data\n    create: ensure-exists\n    kind: disk\n    size: lots",
                "mount.size",
            ),
        ];

        for (index, (mount, expected)) in cases.into_iter().enumerate() {
            let config = write_config(
                dir.path(),
                &format!("invalid-{index}.yaml"),
                &format!("image: alpine\nmounts:\n  - {mount}\n    target: /data\n"),
            );

            let error =
                resolve(&SandboxConfigSources::default().source(SandboxConfigKind::Root, config))
                    .unwrap_err()
                    .to_string();

            assert!(error.contains(expected), "{mount:?}: {error}");
        }
    }

    #[test]
    fn strict_yaml_rejects_unsafe_extensions_and_ambiguous_scalars() {
        let dir = tempfile::tempdir().unwrap();
        let cases = [
            (
                "anchor.yaml",
                "image: &base alpine\nother: *base\n",
                "anchors and aliases",
            ),
            ("tag.yaml", "image: !custom alpine\n", "custom YAML tags"),
            (
                "duplicate.yaml",
                "image: alpine\nimage: python\n",
                "duplicate",
            ),
            (
                "documents.yaml",
                "image: alpine\n---\nimage: python\n",
                "document",
            ),
            (
                "boolean.yaml",
                "image: alpine\nnetwork:\n  trust_host_cas: yes\n",
                "boolean",
            ),
            (
                "mode.yaml",
                "image: alpine\npatches:\n  - mkdir: { path: /x, mode: 0755 }\n",
                "string",
            ),
        ];

        for (name, text, expected) in cases {
            let path = write_config(dir.path(), name, text);
            let error = load_root(&path).unwrap_err().to_string();
            assert!(
                error.to_lowercase().contains(&expected.to_lowercase()),
                "{name}: expected {expected:?} in {error:?}"
            );
        }
    }

    #[test]
    fn commented_yaml_loads_sandbox_configuration() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(
            dir.path(),
            "commented.yaml",
            "# sandbox image\nimage: alpine # pinned by the caller\nmemory: 1G\n",
        );

        let input = load_root(&path).unwrap();

        assert!(matches!(input.image, Some(ImageInput::String(image)) if image == "alpine"));
        assert_eq!(input.memory.as_deref(), Some("1G"));
    }

    #[test]
    fn interpolation_supports_only_braced_environment_names() {
        assert_eq!(interpolate_string("plain").unwrap(), "plain");
        assert_eq!(interpolate_string("$PATH").unwrap(), "$PATH");
        assert!(interpolate_string("${PATH:-fallback}").is_err());
        assert!(interpolate_string("${NOT_CLOSED").is_err());
        assert_eq!(exact_env_reference("${PATH}"), Some("PATH".to_string()));
    }

    #[test]
    fn missing_image_is_reported_after_sparse_resolution() {
        let dir = tempfile::tempdir().unwrap();
        let root = write_config(dir.path(), "policy.yaml", "memory: \"1G\"\n");
        let sources = SandboxConfigSources::default().source(SandboxConfigKind::Root, root);
        let resolved = resolve(&sources).unwrap();

        let error = resolved.image(None, None).unwrap_err().to_string();
        assert!(error.contains("missing required sandbox field `image`"));
        assert!(matches!(
            resolved.image(Some("python"), None).unwrap(),
            ResolvedImage::Image(ref value) if value == "python"
        ));
    }

    #[test]
    fn configuration_requires_an_explicit_source() {
        let resolved = resolve(&SandboxConfigSources::default()).unwrap();

        assert!(!resolved.loaded());
        assert!(
            resolved
                .image(None, None)
                .unwrap_err()
                .to_string()
                .contains("missing required sandbox field `image`")
        );
    }

    #[tokio::test]
    async fn complete_config_lowers_into_a_valid_sandbox_spec() {
        let dir = tempfile::tempdir().unwrap();
        let root = write_config(
            dir.path(),
            "agent.yaml",
            r#"
image: "python:3.12"
cpus: 2
memory: "1G"
max_duration: "2m"
workdir: "/app"
shell: "/bin/bash"
security: restricted
entrypoint: ["/usr/bin/tini", "--"]
cmd: ["python", "app.py"]
env: { MODE: "test" }
labels: { team: "platform" }
rlimits:
  - { resource: nofile, soft: 1024, hard: 2048 }
scripts:
  start: "python app.py"
network:
  policy: public
  allow: ["api.openai.com"]
  strict: true
  max_tcp_connections: 64
  http:
    deny_response: true
    deny_response_format: json
    deny_message: "legacy {host}"
    network_deny_message: "Blocked: {host}"
    secret_deny_message: "Check secret access."
secrets:
  TOKEN:
    value: "literal-test-value"
    allow: ["api.openai.com"]
"#,
        );
        let sources = SandboxConfigSources::default().source(SandboxConfigKind::Root, root);
        let resolved = resolve(&sources);
        if !cfg!(feature = "net") {
            assert!(
                resolved
                    .unwrap_err()
                    .to_string()
                    .contains("networking enabled")
            );
            return;
        }
        let resolved = resolved.unwrap();
        let image = resolved.image(None, None).unwrap();
        let builder = resolved.apply(SandboxBuilder::new("config-test")).unwrap();
        let config = image.apply(builder).unwrap().build().await.unwrap();

        assert_eq!(config.spec.resources.cpus, 2);
        assert_eq!(config.spec.resources.memory_mib, 1024);
        assert_eq!(config.spec.lifecycle.max_duration_secs, Some(120));
        assert_eq!(config.spec.runtime.workdir.as_deref(), Some("/app"));
        assert_eq!(config.spec.runtime.cmd.as_deref().unwrap()[0], "python");
        assert_eq!(
            config.spec.runtime.scripts.get("start").unwrap(),
            "#!/bin/bash\npython app.py\n"
        );
        assert_eq!(config.spec.network.max_tcp_connections, Some(64));
        assert!(config.spec.network.http.deny_response);
        assert_eq!(
            config.spec.network.http.deny_response_format,
            microsandbox_types::HttpDenyResponseFormat::Json
        );
        assert_eq!(
            config.spec.network.http.deny_message.as_deref(),
            Some("legacy {host}")
        );
        assert_eq!(
            config.spec.network.http.network_deny_message.as_deref(),
            Some("Blocked: {host}")
        );
        assert_eq!(
            config.spec.network.http.secret_deny_message.as_deref(),
            Some("Check secret access.")
        );
        assert!(config.spec.network.strict);
        assert_eq!(config.spec.network.ports.len(), 0);
        assert!(config.spec.network.tls.as_ref().unwrap().enabled);
        assert!(config.spec.network.dns.is_none());
    }

    #[test]
    fn scoped_secrets_merge_recursively_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let root = write_config(
            dir.path(),
            "base.yaml",
            r#"
image: "python"
secrets:
  TOKEN:
    allow: ["api.example.com"]
    require_tls_identity: false
"#,
        );
        let scoped = write_config(
            dir.path(),
            "secrets.yaml",
            r#"
TOKEN:
  value: "${HOST_TOKEN}"
  substitution:
    headers: false
    body: true
  passthrough: [api.anthropic.com]
"#,
        );
        let sources = SandboxConfigSources::default()
            .source(SandboxConfigKind::Root, root)
            .source(SandboxConfigKind::Secrets, scoped);

        let resolved = resolve(&sources);
        if !cfg!(feature = "net") {
            assert!(
                resolved
                    .unwrap_err()
                    .to_string()
                    .contains("networking enabled")
            );
            return;
        }
        let resolved = resolved.unwrap();
        let secret = &resolved.input.secrets.unwrap()["TOKEN"];
        assert_eq!(
            secret.allow.as_deref(),
            Some(["api.example.com".to_string()].as_slice())
        );
        assert_eq!(secret.require_tls_identity, Some(false));
        let substitution = secret.substitution.as_ref().unwrap();
        assert_eq!(substitution.headers, Some(false));
        assert_eq!(substitution.body, Some(true));
        assert_eq!(
            secret.passthrough.as_deref(),
            Some(["api.anthropic.com".to_string()].as_slice())
        );
        assert!(matches!(
            secret.value,
            Some(SecretValueInput::Object(SecretValueObject::Env(ref env))) if env == "HOST_TOKEN"
        ));
    }

    #[cfg(feature = "net")]
    #[test]
    fn partial_secret_layers_preserve_policy_until_materialization() {
        use microsandbox_types::{SecretSource, SecretViolationAction};

        let dir = tempfile::tempdir().unwrap();
        let base = write_config(
            dir.path(),
            "base.yaml",
            r#"
secret_violation_action: block-and-terminate
secrets:
  TOKEN:
    placeholder: custom-placeholder
    allow: [a.example]
    substitution: { headers: false, query: true }
    passthrough: [b.example]
    violation_action: block
    require_tls_identity: false
"#,
        );
        let higher = write_config(
            dir.path(),
            "higher.yaml",
            r#"
secret_violation_action: block-and-log
secrets:
  TOKEN:
    value: { $msb_env: HOST_TOKEN }
    substitution: { body: true }
"#,
        );
        let resolved = resolve(
            &SandboxConfigSources::default()
                .source(SandboxConfigKind::Root, base)
                .source(SandboxConfigKind::Root, higher),
        )
        .unwrap();
        let mut spec = microsandbox_types::SandboxSpec::default();
        resolved.config_patch.apply_to(&mut spec);
        let secrets = spec.network.secrets.unwrap();
        assert_eq!(secrets.violation_action, SecretViolationAction::BlockAndLog);
        let secret = &secrets.secrets[0];
        assert_eq!(secret.source, Some(SecretSource::env("HOST_TOKEN")));
        assert!(secret.value.is_empty());
        assert_eq!(secret.placeholder, "custom-placeholder");
        assert_eq!(
            secret.allowed_hosts,
            vec![microsandbox_types::HostPattern::Exact("a.example".into())]
        );
        assert!(!secret.substitution.headers);
        assert!(secret.substitution.query);
        assert!(secret.substitution.body);
        assert_eq!(
            secret.passthrough_hosts,
            vec![microsandbox_types::HostPattern::Exact("b.example".into())]
        );
        assert_eq!(secret.violation_action, Some(SecretViolationAction::Block));
        assert!(!secret.require_tls_identity);
    }

    #[cfg(feature = "net")]
    #[test]
    fn secret_store_references_materialize_override_and_validate() {
        let dir = tempfile::tempdir().unwrap();

        // Object forms materialize to SecretSource::Store / SecretSource::Env, while
        // quoted JSON strings stay literal values.
        let store_only = write_config(
            dir.path(),
            "store-only.yaml",
            r#"
secrets:
  API_KEY:
    value:
      store: service/api-key
    allow: [api.example.com]
  DB_URL:
    value:
      env: HOST_DB_URL
    allow: [db.example.com]
  GCP_CREDS:
    value: '{"store": "not-a-ref"}'
    allow: [oauth2.googleapis.com]
  LEGACY_PASS:
    value:
      literal: "p@ss${not-an-env}"
    allow: [legacy.example.com]
  LITERAL_ENV_SYNTAX:
    value:
      literal: "${PATH}"
    allow: [literal.example.com]
  COMPOSED_SECRET:
    value:
      template: "prefix-${PATH}"
    allow: [template.example.com]
"#,
        );
        let path_env = env::var("PATH").unwrap();
        let resolved = resolve(
            &SandboxConfigSources::default().source(SandboxConfigKind::Root, store_only.clone()),
        )
        .unwrap();
        let mut spec = SandboxSpec::default();
        resolved.config_patch.apply_to(&mut spec);
        let secrets = spec.network.secrets.unwrap();
        let by_name: BTreeMap<&str, _> = secrets
            .secrets
            .iter()
            .map(|entry| (entry.env_var.as_str(), entry))
            .collect();
        assert_eq!(
            by_name["API_KEY"].source,
            Some(SecretSource::store("service/api-key"))
        );
        assert!(by_name["API_KEY"].value.is_empty());
        assert_eq!(
            by_name["DB_URL"].source,
            Some(SecretSource::env("HOST_DB_URL"))
        );
        assert!(by_name["DB_URL"].value.is_empty());
        assert_eq!(by_name["GCP_CREDS"].source, None);
        assert_eq!(
            by_name["GCP_CREDS"].value.as_str(),
            r#"{"store": "not-a-ref"}"#
        );
        assert_eq!(by_name["LEGACY_PASS"].source, None);
        assert_eq!(by_name["LEGACY_PASS"].value.as_str(), "p@ss${not-an-env}");
        assert_eq!(by_name["LITERAL_ENV_SYNTAX"].source, None);
        assert_eq!(by_name["LITERAL_ENV_SYNTAX"].value.as_str(), "${PATH}");
        assert_eq!(by_name["COMPOSED_SECRET"].source, None);
        assert_eq!(
            by_name["COMPOSED_SECRET"].value.as_str(),
            format!("prefix-{path_env}")
        );

        // Scoped --secret-conf also keeps value.literal verbatim without interpolation,
        // expands value.template, and never expands `${...}` in source identifiers.
        let scoped_literal = write_config(
            dir.path(),
            "scoped-literal.yaml",
            r#"
SCOPED_PASS:
  value:
    literal: "literal${unexpanded}"
  allow: [scoped.example.com]
SCOPED_TEMPLATE:
  value:
    template: "scoped-${PATH}"
  allow: [template.example.com]
UNINTERPOLATED_STORE:
  value:
    store: "team/${PATH}"
  allow: [store.example.com]
"#,
        );
        let resolved = resolve(
            &SandboxConfigSources::default().source(SandboxConfigKind::Secrets, scoped_literal),
        )
        .unwrap();
        let mut spec = SandboxSpec::default();
        resolved.config_patch.apply_to(&mut spec);
        let scoped_by_name: BTreeMap<String, _> = spec
            .network
            .secrets
            .unwrap()
            .secrets
            .into_iter()
            .map(|entry| (entry.env_var.clone(), entry))
            .collect();
        assert_eq!(scoped_by_name["SCOPED_PASS"].source, None);
        assert_eq!(
            scoped_by_name["SCOPED_PASS"].value.as_str(),
            "literal${unexpanded}"
        );
        assert_eq!(scoped_by_name["SCOPED_TEMPLATE"].source, None);
        assert_eq!(
            scoped_by_name["SCOPED_TEMPLATE"].value.as_str(),
            format!("scoped-{path_env}")
        );
        assert_eq!(
            scoped_by_name["UNINTERPOLATED_STORE"].source,
            Some(SecretSource::store("team/${PATH}"))
        );

        let uninterpolated_proxy = write_config(
            dir.path(),
            "uninterpolated-proxy.yaml",
            r#"
proxy:
  url: socks5://127.0.0.1:1080
  username: guest
  password_store: "proxy/${PATH}"
"#,
        );
        let resolved = resolve(
            &SandboxConfigSources::default()
                .source(SandboxConfigKind::Network, uninterpolated_proxy),
        )
        .unwrap();
        let mut spec = SandboxSpec::default();
        resolved.config_patch.apply_to(&mut spec);
        let proxy = serde_json::to_value(spec.network.outbound_proxy.unwrap()).unwrap();
        assert_eq!(
            proxy["credentials"]["password"]["reference"],
            "proxy/${PATH}"
        );

        // Higher layer switching from env string to value.store replaces value and inherits allow.
        let base_value = write_config(
            dir.path(),
            "base-value.yaml",
            r#"
secrets:
  API_KEY:
    value: "${API_KEY}"
    allow: [api.example.com]
"#,
        );
        let override_store = write_config(
            dir.path(),
            "override-store.yaml",
            r#"
secrets:
  API_KEY:
    value:
      store: service/override-key
"#,
        );
        let resolved = resolve(
            &SandboxConfigSources::default()
                .source(SandboxConfigKind::Root, base_value)
                .source(SandboxConfigKind::Root, override_store),
        )
        .unwrap();
        let mut spec = SandboxSpec::default();
        resolved.config_patch.apply_to(&mut spec);
        let secret = &spec.network.secrets.unwrap().secrets[0];
        assert_eq!(
            secret.source,
            Some(SecretSource::store("service/override-key"))
        );
        assert_eq!(
            secret.allowed_hosts,
            vec![HostPattern::Exact("api.example.com".into())]
        );

        // Higher layer switching from value.store to value.env replaces value and inherits allow.
        let override_value = write_config(
            dir.path(),
            "override-value.yaml",
            r#"
secrets:
  API_KEY:
    value:
      env: HOST_API_KEY
"#,
        );
        let resolved = resolve(
            &SandboxConfigSources::default()
                .source(SandboxConfigKind::Root, store_only)
                .source(SandboxConfigKind::Root, override_value),
        )
        .unwrap();
        let mut spec = SandboxSpec::default();
        resolved.config_patch.apply_to(&mut spec);
        let secret = spec
            .network
            .secrets
            .unwrap()
            .secrets
            .into_iter()
            .find(|entry| entry.env_var == "API_KEY")
            .unwrap();
        assert_eq!(secret.source, Some(SecretSource::env("HOST_API_KEY")));
        assert_eq!(
            secret.allowed_hosts,
            vec![HostPattern::Exact("api.example.com".into())]
        );

        // Reject invalid object shapes, empty/bad env names, and invalid store references.
        for (name, yaml, needle) in [
            (
                "empty-obj.yaml",
                r#"
secrets:
  API_KEY:
    value: {}
    allow: [api.example.com]
"#,
                "value must contain exactly one of `store`, `env`, `literal`, or `template`",
            ),
            (
                "both.yaml",
                r#"
secrets:
  API_KEY:
    value:
      env: API_KEY
      store: service/api-key
    allow: [api.example.com]
"#,
                "value must contain exactly one of `store`, `env`, `literal`, or `template`",
            ),
            (
                "unknown.yaml",
                r#"
secrets:
  API_KEY:
    value:
      unknown: foo
    allow: [api.example.com]
"#,
                "unknown field `unknown`",
            ),
            (
                "missing-template-var.yaml",
                r#"
secrets:
  API_KEY:
    value:
      template: "prefix-${MSB_TEST_MISSING_TEMPLATE_VAR_999}"
    allow: [api.example.com]
"#,
                "is not set",
            ),
            (
                "braced-env.yaml",
                r#"
secrets:
  API_KEY:
    value:
      env: "${PATH}"
    allow: [api.example.com]
"#,
                r#"invalid environment variable name "${PATH}""#,
            ),
            (
                "bad-env.yaml",
                r#"
secrets:
  API_KEY:
    value:
      env: "123BAD"
    allow: [api.example.com]
"#,
                "invalid environment variable name",
            ),
            (
                "empty.yaml",
                r#"
secrets:
  API_KEY:
    value:
      store: ""
    allow: [api.example.com]
"#,
                "must not be empty",
            ),
            (
                "nul.yaml",
                "secrets:\n  API_KEY:\n    value:\n      store: \"bad\\0ref\"\n    allow: [api.example.com]\n",
                "null byte",
            ),
            (
                "reserved.yaml",
                r#"
secrets:
  API_KEY:
    value:
      store: msb-managed/internal
    allow: [api.example.com]
"#,
                "reserved",
            ),
        ] {
            let path = write_config(dir.path(), name, yaml);
            let error =
                resolve(&SandboxConfigSources::default().source(SandboxConfigKind::Root, path))
                    .unwrap_err();
            assert!(
                error.to_string().contains(needle),
                "{name}: unexpected error {error}"
            );
        }
    }

    #[cfg(feature = "net")]
    #[test]
    fn action_only_secret_patch_keeps_existing_entries() {
        let patch = materialize_network_patch(
            None,
            None,
            Some(&microsandbox_types::SecretViolationAction::BlockAndTerminate),
        )
        .unwrap();
        let mut network = microsandbox_types::NetworkSpec {
            secrets: Some(microsandbox_types::SecretsConfig {
                secrets: vec![
                    serde_json::from_value(serde_json::json!({
                        "env_var": "TOKEN", "placeholder": "$TOKEN",
                    }))
                    .unwrap(),
                ],
                ..Default::default()
            }),
            ..Default::default()
        };
        patch.apply_to(&mut network);
        let secrets = network.secrets.unwrap();
        assert_eq!(secrets.secrets.len(), 1);
        assert_eq!(
            secrets.violation_action,
            microsandbox_types::SecretViolationAction::BlockAndTerminate
        );
        assert!(network.tls.is_none());
    }

    #[cfg(not(feature = "net"))]
    #[test]
    fn action_only_config_requires_networking() {
        let dir = tempfile::tempdir().unwrap();
        let root = write_config(
            dir.path(),
            "action.yaml",
            "secret_violation_action: block-and-terminate\n",
        );
        let error = resolve(&SandboxConfigSources::default().source(SandboxConfigKind::Root, root))
            .unwrap_err();
        assert!(error.to_string().contains("networking enabled"));
    }

    #[test]
    fn project_only_root_fields_point_to_compose() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(dir.path(), "Composefile", "sandboxes: {}\n");

        let error = load_root(&path).unwrap_err().to_string();
        assert!(error.contains("`sandboxes` is project-only"));
        assert!(error.contains("msb compose --conf"));
    }

    #[test]
    fn scoped_network_rejects_the_root_wrapper() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(dir.path(), "network.yaml", "network: { policy: public }\n");
        let sources = SandboxConfigSources::default().source(SandboxConfigKind::Network, path);

        let error = resolve(&sources).unwrap_err().to_string();
        assert!(error.contains("without a `network:` wrapper"));
        assert!(error.contains("use --file"));
    }

    #[tokio::test]
    async fn nested_flat_and_scoped_configs_merge_with_explicit_ceilings() {
        let dir = tempfile::tempdir().unwrap();
        let subdir = dir.path().join("config");
        fs::create_dir(&subdir).unwrap();
        let root = write_config(
            &subdir,
            "Sandboxfile",
            r#"
image: alpine
resources: { cpus: 2, max_cpus: 8, memory: "1G" }
runtime:
  workdir: "/app"
  env: { KEEP: "yes", MODE: "before" }
  events: { record: [] }
filesystem:
  mounts:
    - bind: "./data"
      target: /data
"#,
        );
        let flat = write_config(
            dir.path(),
            "flat.yaml",
            "cpus: 4\nworkdir: /overridden\nenv: { MODE: after }\n",
        );
        let scoped = write_config(dir.path(), "resources.yaml", "max_memory: 4G\nmemory: 2G\n");
        let sources = SandboxConfigSources::default()
            .source(SandboxConfigKind::Root, root)
            .source(SandboxConfigKind::Root, flat)
            .source(SandboxConfigKind::Resources, scoped);

        let resolved = resolve(&sources).unwrap();
        let builder = resolved.apply(SandboxBuilder::new("nested")).unwrap();
        let config = builder.build().await.unwrap();

        assert_eq!(resolved.record_events, Some(vec![]));
        assert_eq!(config.spec.resources.cpus, 4);
        assert_eq!(config.spec.resources.max_cpus, 8);
        assert_eq!(config.spec.resources.memory_mib, 2048);
        assert_eq!(config.spec.resources.max_memory_mib, 4096);
        assert_eq!(config.spec.runtime.workdir.as_deref(), Some("/overridden"));
        assert_eq!(resolved.input.env.as_ref().unwrap()["KEEP"], "yes");
        assert_eq!(resolved.input.env.as_ref().unwrap()["MODE"], "after");
        assert!(matches!(
            &resolved.input.mounts.as_ref().unwrap()[0],
            MountInput::Object(mount) if mount.bind.as_deref() ==
                Some(fs::canonicalize(&subdir).unwrap().join("./data").as_path())
        ));

        let opts = SandboxOpts {
            cpus: Some(9),
            memory: Some("5G".into()),
            ..Default::default()
        };
        let builder = resolved.apply(SandboxBuilder::new("nested-cli")).unwrap();
        let error = resolved
            .apply_cli_options(builder, &opts)
            .unwrap()
            .build()
            .await
            .unwrap_err();
        assert!(error.to_string().contains("max_cpus 8"));

        let opts = SandboxOpts {
            max_cpus: Some(10),
            ..opts
        };
        let builder = resolved.apply(SandboxBuilder::new("nested-cli")).unwrap();
        let error = resolved
            .apply_cli_options(builder, &opts)
            .unwrap()
            .build()
            .await
            .unwrap_err();
        assert!(error.to_string().contains("max_memory 4096 MiB"));

        let opts = SandboxOpts {
            max_memory: Some("6G".into()),
            ..opts
        };
        let builder = resolved.apply(SandboxBuilder::new("nested-cli")).unwrap();
        let config = resolved
            .apply_cli_options(builder, &opts)
            .unwrap()
            .build()
            .await
            .unwrap();
        assert_eq!(config.spec.resources.cpus, 9);
        assert_eq!(config.spec.resources.max_cpus, 10);
        assert_eq!(config.spec.resources.memory_mib, 5120);
        assert_eq!(config.spec.resources.max_memory_mib, 6144);
    }

    #[tokio::test]
    async fn cli_scalars_override_files_and_select_the_script_shell() {
        let dir = tempfile::tempdir().unwrap();
        let root = write_config(
            dir.path(),
            "agent.yaml",
            r#"
image: "python"
memory: "1G"
shell: "/bin/sh"
scripts: { start: "python app.py" }
"#,
        );
        let sources = SandboxConfigSources::default().source(SandboxConfigKind::Root, root);
        let resolved = resolve(&sources).unwrap();
        let opts = SandboxOpts {
            memory: Some("2G".to_string()),
            shell: Some("/bin/bash".to_string()),
            ..SandboxOpts::default()
        };
        let builder = resolved
            .image(None, None)
            .unwrap()
            .apply(SandboxBuilder::new("cli-override"))
            .unwrap();
        let builder = resolved.apply(builder).unwrap();
        let config = crate::commands::common::apply_sandbox_opts_after_config(builder, &opts)
            .unwrap()
            .build()
            .await
            .unwrap();

        assert_eq!(config.spec.resources.memory_mib, 2048);
        assert_eq!(config.spec.runtime.shell.as_deref(), Some("/bin/bash"));
        assert_eq!(
            config.spec.runtime.scripts["start"],
            "#!/bin/bash\npython app.py\n"
        );
    }

    #[test]
    fn ignored_vsock_route_does_not_hide_snapshot_source() {
        #[cfg(unix)]
        let (foreign, local) = (r"\\.\pipe\service:5000", "/run/service.sock:5000");
        #[cfg(windows)]
        let (foreign, local) = ("/run/service.sock:5000", r"\\.\pipe\service:5000");

        let dir = tempfile::tempdir().unwrap();
        let contents = format!("image: {{snapshot: history}}\nvsock: ['{foreign}']\n");
        let file = write_config(dir.path(), "Sandboxfile", &contents);
        let opts = SandboxOpts {
            config: SandboxConfigSources::default().source(SandboxConfigKind::Root, file),
            vsock: vec![local.into()],
            ..Default::default()
        };

        let error = check(&opts.config).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("vsock host path must be absolute")
        );

        assert_eq!(
            snapshot_source_for_reuse(&opts.config).as_deref(),
            Some("history")
        );

        let resolved = resolve_for_launch(&opts).unwrap();
        assert_eq!(resolved.snapshot_source(), Some("history"));
        assert!(resolved.config_patch.vsock.routes.is_none());

        let image = write_config(dir.path(), "image.yaml", "image: alpine\n");
        let sources = opts.config.source(SandboxConfigKind::Root, image);
        assert_eq!(snapshot_source_for_reuse(&sources), None);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn vsock_file_and_cli_lists_replace_earlier_routes() {
        let dir = tempfile::tempdir().unwrap();
        let override_dir = dir.path().join("override");
        fs::create_dir(&override_dir).unwrap();
        let base = write_config(
            dir.path(),
            "base.yaml",
            "image: alpine\nvsock: ['/run/base.sock:5000', '/run/removed.sock:5001']\n",
        );
        let later = write_config(
            &override_dir,
            "later.yaml",
            "vsock: ['./link/../later.sock:5000', '/run/events.sock:5000/dgram']\n",
        );
        let empty = write_config(dir.path(), "empty.yaml", "vsock: []\n");
        let sources = SandboxConfigSources::default()
            .source(SandboxConfigKind::Root, base)
            .source(SandboxConfigKind::Root, later);

        let layered = resolve(&sources)
            .unwrap()
            .apply(SandboxBuilder::new("vsock-layered"))
            .unwrap()
            .build()
            .await
            .unwrap();
        let routes = &layered.spec.vsock.routes;
        assert_eq!(routes.len(), 2);
        let expected = fs::canonicalize(&override_dir)
            .unwrap()
            .join("./link/../later.sock");
        assert_eq!(routes[0].host_socket.as_os_str(), expected.as_os_str());
        assert_eq!(routes[0].port, 5000);
        assert_eq!(
            routes[0].socket_type,
            microsandbox::sandbox::VsockSocketType::Stream
        );
        assert_eq!(routes[1].host_socket, Path::new("/run/events.sock"));
        assert_eq!(routes[1].port, 5000);
        assert_eq!(
            routes[1].socket_type,
            microsandbox::sandbox::VsockSocketType::Dgram
        );

        let opts = SandboxOpts {
            config: sources,
            vsock: vec!["/run/cli.sock:5000".into(), "/run/extra.sock:5002".into()],
            ..Default::default()
        };
        let builder = resolve_for_launch(&opts)
            .unwrap()
            .apply(SandboxBuilder::new("vsock-cli"))
            .unwrap();
        let overridden = crate::commands::common::apply_sandbox_opts_after_config(builder, &opts)
            .unwrap()
            .build()
            .await
            .unwrap();
        let routes = &overridden.spec.vsock.routes;
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].host_socket, Path::new("/run/cli.sock"));
        assert_eq!(routes[1].host_socket, Path::new("/run/extra.sock"));

        let sources = opts.config.source(SandboxConfigKind::Root, empty);
        let cleared = resolve(&sources)
            .unwrap()
            .apply(SandboxBuilder::new("vsock-cleared"))
            .unwrap()
            .build()
            .await
            .unwrap();
        assert!(cleared.spec.vsock.is_empty());
    }

    #[cfg(feature = "net")]
    #[tokio::test]
    async fn cli_network_defaults_replace_the_complete_file_policy() {
        let dir = tempfile::tempdir().unwrap();
        let root = write_config(
            dir.path(),
            "agent.yaml",
            r#"
image: "python"
network:
  policy: open
  deny: ["169.254.169.254"]
  allow: ["api.openai.com"]
secrets:
  TOKEN:
    value: "test-secret"
    allow: ["api.openai.com"]
"#,
        );
        let sources = SandboxConfigSources::default().source(SandboxConfigKind::Root, root);
        let resolved = resolve(&sources).unwrap();
        let opts = SandboxOpts {
            no_net: true,
            ..SandboxOpts::default()
        };
        let builder = resolved
            .image(None, None)
            .unwrap()
            .apply(SandboxBuilder::new("network-override"))
            .unwrap();
        let builder = resolved.apply(builder).unwrap();
        let config = crate::commands::common::apply_sandbox_opts_after_config(builder, &opts)
            .unwrap()
            .build()
            .await
            .unwrap();

        let policy = serde_json::to_value(config.spec.network.policy.as_ref().unwrap()).unwrap();
        assert_eq!(policy["default_egress"], "deny");
        assert_eq!(policy["default_ingress"], "deny");
        assert_eq!(policy["rules"], serde_json::json!([]));
        assert!(config.spec.network.secrets.is_some());
    }

    #[cfg(feature = "net")]
    #[tokio::test]
    async fn cli_network_profiles_replace_the_complete_file_policy() {
        let dir = tempfile::tempdir().unwrap();
        let root = write_config(
            dir.path(),
            "agent.yaml",
            r#"
image: "python"
network:
  policy: open
  deny: ["169.254.169.254"]
  allow: ["api.openai.com"]
"#,
        );
        let sources = SandboxConfigSources::default().source(SandboxConfigKind::Root, root);
        let resolved = resolve(&sources).unwrap();
        let opts = SandboxOpts {
            net: vec!["none".to_string()],
            ..SandboxOpts::default()
        };
        let builder = resolved
            .image(None, None)
            .unwrap()
            .apply(SandboxBuilder::new("network-profile-override"))
            .unwrap();
        let builder = resolved.apply(builder).unwrap();
        let config = crate::commands::common::apply_sandbox_opts_after_config(builder, &opts)
            .unwrap()
            .build()
            .await
            .unwrap();

        let policy = serde_json::to_value(config.spec.network.policy.as_ref().unwrap()).unwrap();
        assert_eq!(policy["default_egress"], "deny");
        assert_eq!(policy["default_ingress"], "deny");
        assert_eq!(policy["rules"], serde_json::json!([]));
    }

    #[cfg(feature = "net")]
    #[tokio::test]
    async fn cli_network_rules_prepend_without_discarding_file_rules() {
        let dir = tempfile::tempdir().unwrap();
        let root = write_config(
            dir.path(),
            "agent.yaml",
            r#"
image: "python"
network:
  policy: open
  deny: ["169.254.169.254"]
  allow: ["api.openai.com"]
"#,
        );
        let sources = SandboxConfigSources::default().source(SandboxConfigKind::Root, root);
        let resolved = resolve(&sources).unwrap();
        let opts = SandboxOpts {
            net_rule: vec!["deny@192.0.2.1".to_string()],
            ..SandboxOpts::default()
        };
        let builder = resolved
            .apply(SandboxBuilder::new("network-rule-order"))
            .unwrap();
        let builder = resolved.image(None, None).unwrap().apply(builder).unwrap();
        let config = crate::commands::common::apply_sandbox_opts_after_config(builder, &opts)
            .unwrap()
            .build()
            .await
            .unwrap();

        let policy = serde_json::to_value(config.spec.network.policy.as_ref().unwrap()).unwrap();
        assert_eq!(policy["rules"].as_array().unwrap().len(), 3);
        assert_eq!(policy["rules"][0]["action"], "deny");
        assert_eq!(policy["rules"][1]["action"], "deny");
        assert_eq!(policy["rules"][2]["action"], "allow");
    }

    #[test]
    fn modes_accept_the_full_four_digit_octal_range() {
        assert_eq!(parse_mode(Some("0644")).unwrap(), Some(0o644));
        assert_eq!(parse_mode(Some("4755")).unwrap(), Some(0o4755));
        assert!(parse_mode(Some("0888")).is_err());
    }

    #[test]
    fn patch_copy_sources_are_validated_before_creation() {
        let input = PatchInput::CopyFile(CopyFilePatchInput {
            src: PathBuf::from("/definitely/not/a/real/msb-config-source"),
            dst: "/app/config".to_string(),
            mode: None,
            replace: false,
        });

        let error = materialize_patch(&input, true).unwrap_err().to_string();
        assert!(error.contains("patch.copy_file.src"));
    }

    #[cfg(feature = "net")]
    #[tokio::test]
    async fn net_conf_parses_and_lowers_tls_intercepted_ports() {
        let dir = tempfile::tempdir().unwrap();
        let src = |kind, file, yaml| {
            SandboxConfigSources::default().source(kind, write_config(dir.path(), file, yaml))
        };
        let lower = |sources: SandboxConfigSources, image: Option<&'static str>| async move {
            let mut b = SandboxBuilder::new("tls-ports-test");
            if let Some(img) = image {
                b = b.image(img);
            }
            resolve(&sources)
                .unwrap()
                .apply(b)
                .unwrap()
                .build()
                .await
                .unwrap()
                .spec
                .network
                .tls
                .unwrap()
        };

        let tls = lower(
            src(
                SandboxConfigKind::Network,
                "net-policy.yaml",
                "policy: public\nallow: [\"dns\", \"internal.example.com\"]\nstrict: true\ntls:\n  enabled: true\n  intercepted_ports: [443, 8442]\n  verify_upstream: true\n  block_quic: true\n",
            ),
            Some("alpine"),
        )
        .await;
        assert!(tls.enabled && tls.verify_upstream && tls.block_quic_on_intercept);
        assert_eq!(tls.intercepted_ports, vec![443, 8442]);

        let default_tls = lower(
            src(
                SandboxConfigKind::Root,
                "omitted.yaml",
                "image: \"alpine\"\nnetwork:\n  tls:\n    enabled: true\n",
            ),
            None,
        )
        .await;
        assert_eq!(default_tls.intercepted_ports, vec![443]);

        check(&src(
            SandboxConfigKind::Root,
            "checked.yaml",
            "image: \"alpine\"\nnetwork:\n  tls:\n    enabled: true\n    intercepted_ports: [443, 8442]\n",
        ))
        .unwrap();

        let err = resolve(&src(
            SandboxConfigKind::Network,
            "zero.yaml",
            "tls:\n  enabled: true\n  intercepted_ports: [443, 0]\n",
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains("network.tls.intercepted_ports") && err.contains("1 and 65535"));

        let empty_tls = lower(
            src(
                SandboxConfigKind::Network,
                "empty.yaml",
                "tls:\n  enabled: true\n  intercepted_ports: []\n",
            ),
            Some("alpine"),
        )
        .await;
        assert!(empty_tls.intercepted_ports.is_empty());
    }

    #[cfg(feature = "net")]
    #[tokio::test]
    async fn tls_intercepted_ports_layering_and_cli_override() {
        let dir = tempfile::tempdir().unwrap();
        let base = write_config(
            dir.path(),
            "base.yaml",
            "image: \"alpine\"\nnetwork:\n  tls:\n    enabled: true\n    intercepted_ports: [443, 8442]\n    bypass: [\"lower.example.com\"]\n",
        );
        let net_override = write_config(
            dir.path(),
            "net.yaml",
            "tls:\n  bypass: [\"higher.example.com\"]\n",
        );
        let resolved = resolve(
            &SandboxConfigSources::default()
                .source(SandboxConfigKind::Root, base)
                .source(SandboxConfigKind::Network, net_override),
        )
        .unwrap();

        let build_tls = |name: &str, opts: SandboxOpts| {
            let builder = resolved.apply(SandboxBuilder::new(name)).unwrap();
            async move {
                crate::commands::common::apply_sandbox_opts_after_config(builder, &opts)
                    .unwrap()
                    .build()
                    .await
                    .unwrap()
                    .spec
                    .network
                    .tls
                    .unwrap()
            }
        };

        let kept = build_tls(
            "tls-keep",
            SandboxOpts {
                tls_bypass: vec!["cli.example.com".into()],
                ..SandboxOpts::default()
            },
        )
        .await;
        assert_eq!(kept.intercepted_ports, vec![443, 8442]);
        assert_eq!(kept.bypass, vec!["higher.example.com", "cli.example.com"]);

        let overridden = build_tls(
            "tls-override",
            SandboxOpts {
                tls_intercept_port: vec![443, 9443],
                ..SandboxOpts::default()
            },
        )
        .await;
        assert_eq!(overridden.intercepted_ports, vec![443, 9443]);
    }
}
