//! Shared portable builder & spec translation for [`BridgeContext`](super::BridgeContext) consumers
//! (`sdk/wasm` for `/web` and `sdk/uniffi` for Swift, Kotlin, and Dart).
//!
//! Translates the JSON builder contract emitted by web/mobile language wrappers
//! into real [`SandboxBuilder`], [`VolumeBuilder`](crate::volume::VolumeBuilder), and
//! `NetworkPolicy` invocations so `sdk/rust` remains the single source of truth for defaults,
//! name/hostname validation, network policy validation, secret placeholders,
//! and structured error codes across every platform.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
#[cfg(feature = "net")]
use microsandbox_network::builder::NetworkBuilder;
use microsandbox_protocol::{AGENT_BACKEND_VM, AGENT_BACKEND_WASM};
use microsandbox_types::{DiskImageFormat, FlatClone, RlimitResource, VolumeMount};
use serde::Deserialize;
use serde_json::Value;

#[cfg(feature = "net")]
use super::network::parse_portable_network_config;
use crate::config::AGENT_BACKEND_AUTO;
use crate::context::Context;
use crate::logs::EventRecordingSelector;
use crate::sandbox::exec::Rlimit;
use crate::sandbox::{
    MountBuilder, PatchBuilder, PullPolicy, RootDiskBuilder, SandboxBuilder, SandboxConfig,
    SecurityProfile,
};
use crate::size::SizeExt;
use crate::volume::{
    VolumeBuilder, VolumeConfig, VolumeKind, validate_volume_config, validate_volume_name,
};
use crate::{LogLevel, MicrosandboxError, MicrosandboxResult, validate_sandbox_name};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct PortableMount {
    guest: String,
    #[serde(default)]
    readonly: bool,
    #[serde(default)]
    noexec: bool,
    #[serde(default)]
    nodev: bool,
    #[serde(default)]
    nosuid: bool,
    #[serde(rename = "overrideUid")]
    override_uid: Option<u32>,
    #[serde(rename = "overrideGid")]
    override_gid: Option<u32>,
    #[serde(flatten)]
    source: MountSource,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum MountSource {
    Bind {
        #[serde(rename = "host", alias = "hostPath", alias = "host_path")]
        host_path: String,
    },
    Disk {
        #[serde(rename = "host", alias = "hostPath", alias = "host_path")]
        host_path: String,
    },
    Owned {
        #[serde(default, rename = "ownedKind")]
        storage: OwnedKind,
        #[serde(rename = "sizeMib")]
        size_mib: Option<u32>,
        #[serde(rename = "quotaMib")]
        quota_mib: Option<u32>,
    },
    Named {
        name: String,
        #[serde(rename = "namedMode")]
        named_mode: Option<String>,
        #[serde(rename = "namedKind")]
        named_kind: Option<String>,
        #[serde(rename = "sizeMib")]
        size_mib: Option<u32>,
        #[serde(rename = "quotaMib")]
        quota_mib: Option<u32>,
        format: Option<String>,
        fstype: Option<String>,
    },
    Tmpfs {
        #[serde(rename = "sizeMib")]
        size_mib: Option<u32>,
    },
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum OwnedKind {
    #[default]
    Dir,
    Disk,
}

#[derive(Deserialize)]
struct PortableLimit {
    resource: String,
    soft: u64,
    hard: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PortableInit {
    cmd: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct PortableRootDisk {
    kind: String,
    size_mib: Option<u32>,
    path: Option<String>,
    format: Option<String>,
    fstype: Option<String>,
    clone_strategy: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "kind")]
enum PortablePatch {
    #[serde(rename = "text")]
    Text {
        path: String,
        content: String,
        mode: Option<u32>,
        #[serde(default)]
        replace: bool,
    },
    #[serde(rename = "file")]
    File {
        path: String,
        #[serde(rename = "contentBase64")]
        content_base64: Option<String>,
        content: Option<Vec<u8>>,
        mode: Option<u32>,
        #[serde(default)]
        replace: bool,
    },
    #[serde(rename = "copyFile")]
    CopyFile {
        src: String,
        dst: String,
        mode: Option<u32>,
        #[serde(default)]
        replace: bool,
    },
    #[serde(rename = "copyDir")]
    CopyDir {
        src: String,
        dst: String,
        #[serde(default)]
        replace: bool,
    },
    #[serde(rename = "symlink")]
    Symlink {
        target: String,
        link: String,
        #[serde(default)]
        replace: bool,
    },
    #[serde(rename = "mkdir")]
    Mkdir { path: String, mode: Option<u32> },
    #[serde(rename = "remove")]
    Remove { path: String },
    #[serde(rename = "append")]
    Append { path: String, content: String },
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum PortableVolumeKind {
    #[default]
    Dir,
    Disk,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PortableVolumeSpec {
    name: String,
    #[serde(default)]
    kind: PortableVolumeKind,
    quota_mib: Option<u32>,
    size_mib: Option<u32>,
    #[serde(default)]
    labels: BTreeMap<String, String>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl PortableMount {
    fn build(self) -> MicrosandboxResult<VolumeMount> {
        if self.guest.trim().is_empty() {
            return Err(MicrosandboxError::InvalidConfig(
                "guest must be non-empty".into(),
            ));
        }
        let mount = MountBuilder::new(self.guest);
        let mut mount = match self.source {
            MountSource::Disk { host_path } => {
                if host_path.trim().is_empty() {
                    return Err(MicrosandboxError::InvalidConfig(
                        "disk host must be non-empty".into(),
                    ));
                }
                mount.disk(host_path)
            }
            MountSource::Owned {
                storage,
                size_mib,
                quota_mib,
            } => mount.owned_with(|volume| {
                let mut volume = match storage {
                    OwnedKind::Dir => volume.directory(),
                    OwnedKind::Disk => volume.disk(),
                };
                if let Some(size) = size_mib {
                    volume = volume.size(size.mib());
                }
                if let Some(quota) = quota_mib {
                    volume = volume.quota(quota.mib());
                }
                volume
            }),
            MountSource::Bind { host_path } => {
                if host_path.trim().is_empty() {
                    return Err(MicrosandboxError::InvalidConfig(
                        "bind host must be non-empty".into(),
                    ));
                }
                mount.bind(host_path)
            }
            MountSource::Named {
                name,
                named_mode,
                named_kind,
                size_mib,
                quota_mib,
                format,
                fstype,
            } => {
                if name.trim().is_empty() {
                    return Err(MicrosandboxError::InvalidConfig(
                        "volume name must be non-empty".into(),
                    ));
                }
                if format.is_some() || fstype.is_some() {
                    return Err(MicrosandboxError::InvalidConfig(
                        "named volume mount does not accept format or fstype".into(),
                    ));
                }
                if size_mib == Some(0) {
                    return Err(MicrosandboxError::InvalidConfig(
                        "sizeMib must be positive".into(),
                    ));
                }
                if quota_mib == Some(0) {
                    return Err(MicrosandboxError::InvalidConfig(
                        "quotaMib must be positive".into(),
                    ));
                }
                let kind = match named_kind
                    .as_deref()
                    .map(str::to_ascii_lowercase)
                    .as_deref()
                {
                    None | Some("dir") | Some("directory") => VolumeKind::Directory,
                    Some("disk") => VolumeKind::Disk,
                    Some(other) => {
                        return Err(MicrosandboxError::InvalidConfig(format!(
                            "invalid namedKind `{other}` (expected \"dir\" or \"disk\")"
                        )));
                    }
                };
                if kind == VolumeKind::Directory && size_mib.is_some() {
                    return Err(MicrosandboxError::InvalidConfig(
                        "sizeMib is only valid for disk named volumes".into(),
                    ));
                }
                if kind == VolumeKind::Disk && quota_mib.is_some() {
                    return Err(MicrosandboxError::InvalidConfig(
                        "quotaMib is only valid for directory named volumes".into(),
                    ));
                }
                match named_mode
                    .as_deref()
                    .map(str::to_ascii_lowercase)
                    .as_deref()
                {
                    Some("existing") => {
                        if kind == VolumeKind::Disk || size_mib.is_some() || quota_mib.is_some() {
                            return Err(MicrosandboxError::InvalidConfig(
                                "existing named volume mount cannot specify disk kind, sizeMib, or quotaMib"
                                    .into(),
                            ));
                        }
                        mount.named(name)
                    }
                    Some("create") => mount.named_with(name, |mut b| {
                        b = b.create();
                        b = match kind {
                            VolumeKind::Directory => b.directory(),
                            VolumeKind::Disk => b.disk(),
                        };
                        if let Some(size) = size_mib {
                            b = b.size(size.mib());
                        }
                        if let Some(quota) = quota_mib {
                            b = b.quota(quota.mib());
                        }
                        b
                    }),
                    None | Some("ensure-exists") | Some("ensure_exists") => {
                        mount.named_with(name, |mut b| {
                            b = b.ensure_exists();
                            b = match kind {
                                VolumeKind::Directory => b.directory(),
                                VolumeKind::Disk => b.disk(),
                            };
                            if let Some(size) = size_mib {
                                b = b.size(size.mib());
                            }
                            if let Some(quota) = quota_mib {
                                b = b.quota(quota.mib());
                            }
                            b
                        })
                    }
                    Some(other) => {
                        return Err(MicrosandboxError::InvalidConfig(format!(
                            "invalid namedMode `{other}` (expected \"existing\", \"create\", or \"ensure-exists\")"
                        )));
                    }
                }
            }
            MountSource::Tmpfs { size_mib } => match size_mib {
                Some(0) => {
                    return Err(MicrosandboxError::InvalidConfig(
                        "sizeMib must be positive".into(),
                    ));
                }
                Some(size) => mount.tmpfs().size(size.mib()),
                None => mount.tmpfs(),
            },
        };
        if self.readonly {
            mount = mount.readonly();
        }
        if self.noexec {
            mount = mount.noexec();
        }
        if self.nodev {
            mount = mount.nodev();
        }
        if self.nosuid {
            mount = mount.nosuid();
        }
        match (self.override_uid, self.override_gid) {
            (Some(uid), Some(gid)) => {
                mount = mount.owner(uid, gid);
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err(MicrosandboxError::InvalidConfig(
                    "mount overrideUid and overrideGid must be specified together".into(),
                ));
            }
            (None, None) => {}
        }
        mount.build()
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Build and validate a [`SandboxConfig`] from the portable JSON builder spec
/// used by `/web`, Swift, Kotlin, and Dart wrappers through the real
/// [`SandboxBuilder`].
pub async fn build_portable_sandbox_config(
    ctx: Arc<dyn Context>,
    spec: &Value,
) -> MicrosandboxResult<SandboxConfig> {
    if !spec.is_object() {
        return Err(MicrosandboxError::InvalidConfig(
            "sandbox spec must be a JSON object".to_owned(),
        ));
    }

    let name = spec
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| MicrosandboxError::InvalidConfig("sandbox name is required".to_owned()))?;
    validate_sandbox_name(name)?;

    let mut builder = SandboxBuilder::for_context(ctx, name);

    if let Some(raw_runtime) = spec.get("runtime")
        && !raw_runtime.is_null()
    {
        let runtime = raw_runtime.as_str().ok_or_else(|| {
            MicrosandboxError::InvalidConfig("runtime must be a string".to_owned())
        })?;
        if !runtime.is_empty() {
            match runtime {
                AGENT_BACKEND_VM | AGENT_BACKEND_WASM | AGENT_BACKEND_AUTO => {
                    builder = builder.runtime(runtime);
                }
                other => {
                    return Err(MicrosandboxError::InvalidConfig(format!(
                        "invalid runtime `{other}` (expected \"vm\", \"wasm\", or \"auto\")"
                    )));
                }
            }
        }
    }

    let parse_root_disk_value = |raw: &Value| -> MicrosandboxResult<PortableRootDisk> {
        if !raw.is_object() {
            return Err(MicrosandboxError::InvalidConfig(
                "rootDisk must be a JSON object".to_owned(),
            ));
        }
        let mut parsed = serde_json::from_value::<PortableRootDisk>(raw.clone())
            .map_err(|err| MicrosandboxError::InvalidConfig(format!("invalid rootDisk: {err}")))?;
        parsed.kind = parsed.kind.to_ascii_lowercase();
        if let Some(fmt) = parsed.format.as_mut() {
            *fmt = fmt.to_ascii_lowercase();
        }
        if let Some(cs) = parsed.clone_strategy.as_mut() {
            *cs = cs.to_ascii_lowercase();
        }
        Ok(parsed)
    };
    let top_root_disk = spec
        .get("rootDisk")
        .filter(|v| !v.is_null())
        .map(parse_root_disk_value)
        .transpose()?;
    let nested_root_disk = spec
        .get("imageConfig")
        .and_then(Value::as_object)
        .and_then(|img| img.get("rootDisk"))
        .filter(|v| !v.is_null())
        .map(parse_root_disk_value)
        .transpose()?;
    let parsed_root_disk = match (top_root_disk, nested_root_disk) {
        (Some(top), Some(nested)) if top != nested => {
            return Err(MicrosandboxError::InvalidConfig(
                "conflicting rootDisk declarations between rootDisk and imageConfig.rootDisk"
                    .to_owned(),
            ));
        }
        (Some(top), _) => Some(top),
        (None, Some(nested)) => Some(nested),
        (None, None) => None,
    };

    if let Some(img_cfg) = spec.get("imageConfig").and_then(Value::as_object) {
        match img_cfg.get("kind").and_then(Value::as_str) {
            Some("bind") => {
                if parsed_root_disk.is_some() {
                    return Err(MicrosandboxError::InvalidConfig(
                        "rootDisk is not supported with bind rootfs images".to_owned(),
                    ));
                }
                let path = img_cfg
                    .get("path")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        MicrosandboxError::InvalidConfig(
                            "bind imageConfig requires a non-empty path".to_owned(),
                        )
                    })?;
                builder = builder.image_with(|img| img.bind(path));
            }
            Some("disk") => {
                if parsed_root_disk.is_some() {
                    return Err(MicrosandboxError::InvalidConfig(
                        "rootDisk is not supported with disk rootfs images".to_owned(),
                    ));
                }
                let path = img_cfg
                    .get("path")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        MicrosandboxError::InvalidConfig(
                            "disk imageConfig requires a non-empty path".to_owned(),
                        )
                    })?;
                let format = img_cfg
                    .get("format")
                    .and_then(Value::as_str)
                    .map(parse_disk_format)
                    .transpose()?;
                let fstype = img_cfg
                    .get("fstype")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                if let Some(fmt) = format {
                    let ext = std::path::Path::new(path)
                        .extension()
                        .and_then(|e| e.to_str())
                        .unwrap_or("");
                    if DiskImageFormat::from_extension(ext) != Some(fmt) {
                        return Err(MicrosandboxError::InvalidConfig(format!(
                            "disk imageConfig format does not match path extension: {path}"
                        )));
                    }
                }
                builder = builder.image_with(|img| {
                    let mut d = img.disk(path);
                    if let Some(fs) = fstype {
                        d = d.fstype(fs);
                    }
                    d
                });
            }
            _ => {
                let reference = spec
                    .get("image")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        img_cfg
                            .get("reference")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                    });
                if let Some(reference) = reference {
                    if let Some(rd) = parsed_root_disk {
                        let apply = build_root_disk_applier(rd)?;
                        builder =
                            builder.image_with(|img| img.oci(reference).root_disk_with(apply));
                    } else {
                        builder = builder.image(reference);
                    }
                }
            }
        }
    } else if let Some(image) = spec.get("image").and_then(Value::as_str)
        && !image.is_empty()
    {
        if let Some(rd) = parsed_root_disk {
            let apply = build_root_disk_applier(rd)?;
            builder = builder.image_with(|img| img.oci(image).root_disk_with(apply));
        } else {
            builder = builder.image(image);
        }
    } else if parsed_root_disk.is_some() {
        return Err(MicrosandboxError::InvalidConfig(
            "rootDisk requires an OCI image".to_owned(),
        ));
    }

    if let Some(cpus) = positive_number(spec, "cpus")? {
        let count = u8::try_from(cpus)
            .map_err(|_| MicrosandboxError::InvalidConfig(format!("invalid cpus value: {cpus}")))?;
        builder = builder.cpus(count);
    }
    if let Some(max_cpus) = positive_number(spec, "maxCpus")? {
        let count = u8::try_from(max_cpus).map_err(|_| {
            MicrosandboxError::InvalidConfig(format!("invalid maxCpus value: {max_cpus}"))
        })?;
        builder = builder.max_cpus(count);
    }

    if let Some(mem) = positive_number(spec, "memoryMib")? {
        let mib = u32::try_from(mem).map_err(|_| {
            MicrosandboxError::InvalidConfig(format!("invalid memoryMib value: {mem}"))
        })?;
        builder = builder.memory(mib.mib());
    }
    if let Some(max_mem) = positive_number(spec, "maxMemoryMib")? {
        let mib = u32::try_from(max_mem).map_err(|_| {
            MicrosandboxError::InvalidConfig(format!("invalid maxMemoryMib value: {max_mem}"))
        })?;
        builder = builder.max_memory(mib.mib());
    }

    if let Some(hostname) = spec.get("hostname").and_then(Value::as_str)
        && !hostname.is_empty()
    {
        builder = builder.hostname(hostname);
    }
    if let Some(workdir) = spec.get("workdir").and_then(Value::as_str) {
        builder = builder.workdir(workdir);
    }
    if let Some(shell) = spec.get("shell").and_then(Value::as_str)
        && !shell.is_empty()
    {
        builder = builder.shell(shell);
    }
    if let Some(user) = spec.get("user").and_then(Value::as_str) {
        builder = builder.user(user);
    }

    if let Some(env_obj) = spec.get("env").and_then(Value::as_object) {
        let vars: Vec<(&str, &str)> = env_obj
            .iter()
            .filter_map(|(k, v)| v.as_str().map(|val| (k.as_str(), val)))
            .collect();
        builder = builder.envs(vars);
    }

    if let Some(labels_obj) = spec.get("labels").and_then(Value::as_object) {
        let labels: Vec<(&str, &str)> = labels_obj
            .iter()
            .filter_map(|(k, v)| v.as_str().map(|val| (k.as_str(), val)))
            .collect();
        builder = builder.labels(labels);
    }

    if spec.get("rlimits").is_some() {
        let limits = collection(spec, "rlimits", |item| {
            let limit = PortableLimit::deserialize(item)
                .map_err(|err| MicrosandboxError::InvalidConfig(err.to_string()))?;
            if limit.soft > limit.hard {
                return Err(MicrosandboxError::InvalidConfig("soft exceeds hard".into()));
            }
            Ok(Rlimit {
                resource: parse_rlimit_resource(&limit.resource)?,
                soft: limit.soft,
                hard: limit.hard,
            })
        })?;
        builder = builder.rlimits(limits);
    }

    if let Some(entrypoint) = spec.get("entrypoint").and_then(Value::as_array) {
        let items: Vec<String> = entrypoint
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        builder = builder.entrypoint(items);
    }
    if let Some(cmd) = spec.get("cmd").and_then(Value::as_array) {
        let items: Vec<String> = cmd
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        builder = builder.cmd(items);
    }
    if let Some(scripts_obj) = spec.get("scripts").and_then(Value::as_object) {
        let scripts: Vec<(&str, &str)> = scripts_obj
            .iter()
            .filter_map(|(k, v)| v.as_str().map(|content| (k.as_str(), content)))
            .collect();
        builder = builder.scripts(scripts);
    }

    if let Some(raw_init) = spec.get("init").filter(|v| !v.is_null()) {
        if !raw_init.is_object() {
            return Err(MicrosandboxError::InvalidConfig(
                "init must be a JSON object".to_owned(),
            ));
        }
        let parsed_init: PortableInit = serde_json::from_value(raw_init.clone())
            .map_err(|err| MicrosandboxError::InvalidConfig(format!("invalid init: {err}")))?;
        if parsed_init.cmd.trim().is_empty() {
            return Err(MicrosandboxError::InvalidConfig(
                "init.cmd must be non-empty".to_owned(),
            ));
        }
        builder = builder.init_with(parsed_init.cmd, |init| {
            init.args(parsed_init.args).envs(parsed_init.env)
        });
    }

    if spec.get("patches").is_some() {
        let parsed_patches = collection(spec, "patches", |item| {
            if !item.is_object() {
                return Err(MicrosandboxError::InvalidConfig(
                    "patch entry must be a JSON object".to_owned(),
                ));
            }
            PortablePatch::deserialize(item)
                .map_err(|err| MicrosandboxError::InvalidConfig(err.to_string()))
        })?;
        if !parsed_patches.is_empty() {
            let mut patch_actions = Vec::with_capacity(parsed_patches.len());
            for patch in parsed_patches {
                patch_actions.push(decode_portable_patch(patch)?);
            }
            builder = builder.patch(|mut pb| {
                for action in patch_actions {
                    pb = apply_decoded_patch(pb, action);
                }
                pb
            });
        }
    }

    let mounts = collection(spec, "volumes", |item| {
        PortableMount::deserialize(item)
            .map_err(|err| MicrosandboxError::InvalidConfig(err.to_string()))?
            .build()
    })?;
    builder = builder.add_volume_mounts(mounts);

    if let Some(security) = spec.get("security").and_then(Value::as_str) {
        builder = match security {
            "restricted" => builder.security(SecurityProfile::Restricted),
            "default" => builder.security(SecurityProfile::Default),
            other => {
                return Err(MicrosandboxError::InvalidConfig(format!(
                    "invalid security profile `{other}`"
                )));
            }
        };
    }

    if let Some(level) = spec.get("logLevel").and_then(Value::as_str) {
        let parsed = LogLevel::from_str(level).map_err(|_| {
            MicrosandboxError::InvalidConfig(format!("invalid log level `{level}`"))
        })?;
        builder = builder.log_level(parsed);
    }
    if spec
        .get("quietLogs")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        builder = builder.quiet_logs();
    }
    if let Some(ephemeral) = spec.get("ephemeral").and_then(Value::as_bool) {
        builder = builder.ephemeral(ephemeral);
    }
    if let Some(pull) = spec.get("pullPolicy").and_then(Value::as_str) {
        builder = builder.pull_policy(parse_pull_policy(pull)?);
    }
    if spec
        .get("replace")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        if let Some(timeout_ms) = spec.get("replaceTimeoutMs").and_then(Value::as_u64) {
            builder = builder.replace_with_timeout(Duration::from_millis(timeout_ms));
        } else {
            builder = builder.replace();
        }
    }
    if let Some(raw_disabled) = spec.get("metricsSampleDisabled")
        && !raw_disabled.is_null()
    {
        let disabled = raw_disabled.as_bool().ok_or_else(|| {
            MicrosandboxError::InvalidConfig("metricsSampleDisabled must be a boolean".to_owned())
        })?;
        if disabled {
            builder = builder.disable_metrics_sample();
        }
    }
    if let Some(raw_interval) = spec.get("metricsSampleIntervalMs") {
        if raw_interval.is_null() {
            builder = builder.disable_metrics_sample();
        } else if let Some(ms) = raw_interval.as_u64() {
            if ms == 0 {
                builder = builder.disable_metrics_sample();
            } else {
                builder = builder.metrics_sample_interval(Duration::from_millis(ms));
            }
        } else {
            return Err(MicrosandboxError::InvalidConfig(format!(
                "invalid metricsSampleIntervalMs value: {raw_interval}"
            )));
        }
    }
    if let Some(secs) = spec.get("maxDurationSeconds").and_then(Value::as_u64) {
        builder = builder.max_duration(Duration::from_secs(secs));
    }
    if let Some(secs) = spec.get("idleTimeoutSeconds").and_then(Value::as_u64) {
        builder = builder.idle_timeout(Duration::from_secs(secs));
    }
    if let Some(raw_events) = spec.get("recordEvents").filter(|v| !v.is_null()) {
        let selectors: Vec<EventRecordingSelector> = serde_json::from_value(raw_events.clone())
            .map_err(|err| {
                MicrosandboxError::InvalidConfig(format!("invalid recordEvents: {err}"))
            })?;
        builder = builder.record_event_filters(selectors);
    }

    #[cfg(feature = "net")]
    if let Some(net) = spec.get("network").filter(|v| v.is_object()) {
        let parsed_net = parse_portable_network_config(net)?;
        if !parsed_net.enabled {
            builder = builder.disable_network();
        } else {
            builder = builder.network(move |_| NetworkBuilder::from_config(parsed_net));
        }
    }

    builder.build().await
}

/// Build and validate a [`VolumeConfig`] from portable JSON through [`VolumeBuilder`].
pub fn build_portable_volume_config(spec: &Value) -> MicrosandboxResult<VolumeConfig> {
    if !spec.is_object() {
        return Err(MicrosandboxError::InvalidConfig(
            "volume spec must be a JSON object".to_owned(),
        ));
    }
    let parsed: PortableVolumeSpec = serde_json::from_value(spec.clone())
        .map_err(|err| MicrosandboxError::InvalidConfig(format!("invalid volume spec: {err}")))?;
    if parsed.name.trim().is_empty() {
        return Err(MicrosandboxError::InvalidConfig(
            "volume name cannot be empty".to_owned(),
        ));
    }
    validate_volume_name(&parsed.name)?;

    let mut builder = VolumeBuilder::new(parsed.name);
    builder = match parsed.kind {
        PortableVolumeKind::Dir => builder.directory(),
        PortableVolumeKind::Disk => builder.disk(),
    };
    if let Some(quota) = parsed.quota_mib {
        if quota == 0 {
            return Err(MicrosandboxError::InvalidConfig(
                "quotaMib must be a positive integer".to_owned(),
            ));
        }
        builder = builder.quota(quota.mib());
    }
    if let Some(size) = parsed.size_mib {
        if size == 0 {
            return Err(MicrosandboxError::InvalidConfig(
                "sizeMib must be a positive integer".to_owned(),
            ));
        }
        builder = builder.size(size.mib());
    }
    if !parsed.labels.is_empty() {
        builder = builder.labels(parsed.labels);
    }

    let config = builder.build();
    validate_volume_config(&config)?;
    Ok(config)
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

fn positive_number(spec: &Value, field: &str) -> MicrosandboxResult<Option<u64>> {
    spec.get(field)
        .map(|value| {
            value.as_u64().filter(|n| *n > 0).ok_or_else(|| {
                MicrosandboxError::InvalidConfig(format!("{field} must be a positive integer"))
            })
        })
        .transpose()
}

fn parse_disk_format(raw: &str) -> MicrosandboxResult<DiskImageFormat> {
    match raw.to_ascii_lowercase().as_str() {
        "raw" => Ok(DiskImageFormat::Raw),
        "qcow2" => Ok(DiskImageFormat::Qcow2),
        "vmdk" => Ok(DiskImageFormat::Vmdk),
        other => Err(MicrosandboxError::InvalidConfig(format!(
            "invalid disk format `{other}`"
        ))),
    }
}

fn parse_flat_clone(raw: &str) -> MicrosandboxResult<FlatClone> {
    match raw.to_ascii_lowercase().as_str() {
        "auto" => Ok(FlatClone::Auto),
        "reflink" => Ok(FlatClone::Reflink),
        "copy" => Ok(FlatClone::Copy),
        other => Err(MicrosandboxError::InvalidConfig(format!(
            "invalid rootDisk cloneStrategy `{other}`"
        ))),
    }
}

fn build_root_disk_applier(
    rd: PortableRootDisk,
) -> MicrosandboxResult<impl FnOnce(RootDiskBuilder) -> RootDiskBuilder> {
    let kind = rd.kind.to_ascii_lowercase();
    let format = rd.format.as_deref().map(parse_disk_format).transpose()?;
    let clone = rd
        .clone_strategy
        .as_deref()
        .map(parse_flat_clone)
        .transpose()?;
    match kind.as_str() {
        "tmpfs" | "disk" | "flat" => {}
        other => {
            return Err(MicrosandboxError::InvalidConfig(format!(
                "invalid rootDisk kind `{other}`"
            )));
        }
    }
    if rd.size_mib == Some(0) {
        return Err(MicrosandboxError::InvalidConfig(
            "rootDisk.sizeMib must be positive".to_owned(),
        ));
    }
    if kind != "disk" && rd.path.is_some() {
        return Err(MicrosandboxError::InvalidConfig(format!(
            "rootDisk.path is not valid for rootDisk kind `{kind}`"
        )));
    }
    if kind == "disk" && rd.path.is_some() && rd.size_mib.is_some() {
        return Err(MicrosandboxError::InvalidConfig(
            "rootDisk.sizeMib cannot be combined with rootDisk.path".to_owned(),
        ));
    }
    Ok(move |mut b: RootDiskBuilder| {
        match kind.as_str() {
            "tmpfs" => {
                b = b.tmpfs();
            }
            "flat" => {
                b = b.flat();
            }
            "disk" => {
                if let Some(path) = rd.path {
                    b = b.disk_image(path);
                }
            }
            _ => {}
        }
        if let Some(size) = rd.size_mib {
            b = b.size(size.mib());
        }
        if let Some(fmt) = format {
            b = b.format(fmt);
        }
        if let Some(fs) = rd.fstype {
            b = b.fstype(fs);
        }
        if let Some(strategy) = clone {
            b = b.clone_strategy(strategy);
        }
        b
    })
}

enum DecodedPatch {
    Text {
        path: String,
        content: String,
        mode: Option<u32>,
        replace: bool,
    },
    File {
        path: String,
        content: Vec<u8>,
        mode: Option<u32>,
        replace: bool,
    },
    CopyFile {
        src: String,
        dst: String,
        mode: Option<u32>,
        replace: bool,
    },
    CopyDir {
        src: String,
        dst: String,
        replace: bool,
    },
    Symlink {
        target: String,
        link: String,
        replace: bool,
    },
    Mkdir {
        path: String,
        mode: Option<u32>,
    },
    Remove {
        path: String,
    },
    Append {
        path: String,
        content: String,
    },
}

fn decode_portable_patch(patch: PortablePatch) -> MicrosandboxResult<DecodedPatch> {
    match patch {
        PortablePatch::Text {
            path,
            content,
            mode,
            replace,
        } => Ok(DecodedPatch::Text {
            path,
            content,
            mode,
            replace,
        }),
        PortablePatch::File {
            path,
            content_base64,
            content,
            mode,
            replace,
        } => {
            let bytes = if let Some(b64) = content_base64 {
                BASE64_STANDARD.decode(b64).map_err(|err| {
                    MicrosandboxError::InvalidConfig(format!("invalid patch contentBase64: {err}"))
                })?
            } else if let Some(raw) = content {
                raw
            } else {
                return Err(MicrosandboxError::InvalidConfig(
                    "file patch requires contentBase64 or content".to_owned(),
                ));
            };
            Ok(DecodedPatch::File {
                path,
                content: bytes,
                mode,
                replace,
            })
        }
        PortablePatch::CopyFile {
            src,
            dst,
            mode,
            replace,
        } => Ok(DecodedPatch::CopyFile {
            src,
            dst,
            mode,
            replace,
        }),
        PortablePatch::CopyDir { src, dst, replace } => {
            Ok(DecodedPatch::CopyDir { src, dst, replace })
        }
        PortablePatch::Symlink {
            target,
            link,
            replace,
        } => Ok(DecodedPatch::Symlink {
            target,
            link,
            replace,
        }),
        PortablePatch::Mkdir { path, mode } => Ok(DecodedPatch::Mkdir { path, mode }),
        PortablePatch::Remove { path } => Ok(DecodedPatch::Remove { path }),
        PortablePatch::Append { path, content } => Ok(DecodedPatch::Append { path, content }),
    }
}

fn apply_decoded_patch(pb: PatchBuilder, patch: DecodedPatch) -> PatchBuilder {
    match patch {
        DecodedPatch::Text {
            path,
            content,
            mode,
            replace,
        } => pb.text(path, content, mode, replace),
        DecodedPatch::File {
            path,
            content,
            mode,
            replace,
        } => pb.file(path, content, mode, replace),
        DecodedPatch::CopyFile {
            src,
            dst,
            mode,
            replace,
        } => pb.copy_file(src, dst, mode, replace),
        DecodedPatch::CopyDir { src, dst, replace } => pb.copy_dir(src, dst, replace),
        DecodedPatch::Symlink {
            target,
            link,
            replace,
        } => pb.symlink(target, link, replace),
        DecodedPatch::Mkdir { path, mode } => pb.mkdir(path, mode),
        DecodedPatch::Remove { path } => pb.remove(path),
        DecodedPatch::Append { path, content } => pb.append(path, content),
    }
}

pub(super) fn collection<T>(
    spec: &Value,
    field: &str,
    decode: impl Fn(&Value) -> MicrosandboxResult<T>,
) -> MicrosandboxResult<Vec<T>> {
    let Some(raw) = spec.get(field) else {
        return Ok(Vec::new());
    };
    let items = raw
        .as_array()
        .ok_or_else(|| MicrosandboxError::InvalidConfig(format!("{field} must be an array")))?;
    let mut result = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        result.push(
            decode(item).map_err(|err| {
                MicrosandboxError::InvalidConfig(format!("{field}[{index}]: {err}"))
            })?,
        );
    }
    Ok(result)
}

fn parse_rlimit_resource(raw: &str) -> MicrosandboxResult<RlimitResource> {
    match raw {
        "as" => Ok(RlimitResource::As),
        "core" => Ok(RlimitResource::Core),
        "cpu" => Ok(RlimitResource::Cpu),
        "data" => Ok(RlimitResource::Data),
        "fsize" => Ok(RlimitResource::Fsize),
        "locks" => Ok(RlimitResource::Locks),
        "memlock" => Ok(RlimitResource::Memlock),
        "msgqueue" => Ok(RlimitResource::Msgqueue),
        "nice" => Ok(RlimitResource::Nice),
        "nofile" => Ok(RlimitResource::Nofile),
        "nproc" => Ok(RlimitResource::Nproc),
        "rss" => Ok(RlimitResource::Rss),
        "rtprio" => Ok(RlimitResource::Rtprio),
        "rttime" => Ok(RlimitResource::Rttime),
        "sigpending" => Ok(RlimitResource::Sigpending),
        "stack" => Ok(RlimitResource::Stack),
        other => Err(MicrosandboxError::InvalidConfig(format!(
            "invalid rlimit resource `{other}`"
        ))),
    }
}

fn parse_pull_policy(raw: &str) -> MicrosandboxResult<PullPolicy> {
    match raw {
        "if-missing" => Ok(PullPolicy::IfMissing),
        "always" => Ok(PullPolicy::Always),
        "never" => Ok(PullPolicy::Never),
        other => Err(MicrosandboxError::InvalidConfig(format!(
            "invalid pull policy `{other}`"
        ))),
    }
}
