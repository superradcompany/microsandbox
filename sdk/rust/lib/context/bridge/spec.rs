//! Shared portable builder & spec translation for [`BridgeContext`](super::BridgeContext) consumers
//! (`sdk/wasm` for `/web` and `sdk/uniffi` for Swift, Kotlin, and Dart).
//!
//! Translates the JSON builder contract emitted by web/mobile language wrappers
//! into real [`SandboxBuilder`], [`VolumeBuilder`](crate::volume::VolumeBuilder), and
//! `NetworkPolicy` invocations so `sdk/rust` remains the single source of truth for defaults,
//! name/hostname validation, network policy validation, secret placeholders,
//! and structured error codes across every platform.

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "net")]
use microsandbox_network::builder::NetworkBuilder;
use microsandbox_protocol::{AGENT_BACKEND_VM, AGENT_BACKEND_WASM};
use microsandbox_types::{RlimitResource, VolumeMount};
use serde::Deserialize;
use serde_json::Value;

#[cfg(feature = "net")]
use super::network::parse_portable_network_config;
use crate::config::AGENT_BACKEND_AUTO;
use crate::context::Context;
use crate::sandbox::exec::Rlimit;
use crate::sandbox::{MountBuilder, PullPolicy, SandboxBuilder, SandboxConfig, SecurityProfile};
use crate::size::SizeExt;
use crate::volume::{VolumeConfig, VolumeKind, validate_volume_name};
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
            MountSource::Named { name } => {
                if name.trim().is_empty() {
                    return Err(MicrosandboxError::InvalidConfig(
                        "volume name must be non-empty".into(),
                    ));
                }
                mount.named(name)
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

    if let Some(image) = spec.get("image").and_then(Value::as_str)
        && !image.is_empty()
    {
        builder = builder.image(image);
    } else if let Some(img_cfg) = spec.get("imageConfig").and_then(Value::as_object)
        && let Some(reference) = img_cfg.get("reference").and_then(Value::as_str)
        && !reference.is_empty()
    {
        builder = builder.image(reference);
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

/// Build and validate a [`VolumeConfig`] from portable JSON.
pub fn build_portable_volume_config(spec: &Value) -> MicrosandboxResult<VolumeConfig> {
    let name = spec
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| MicrosandboxError::InvalidConfig("volume name is required".to_owned()))?;
    if name.trim().is_empty() {
        return Err(MicrosandboxError::InvalidConfig(
            "volume name cannot be empty".to_owned(),
        ));
    }
    validate_volume_name(name)?;

    let kind = match spec.get("kind").and_then(Value::as_str) {
        Some("disk") => VolumeKind::Disk,
        Some("dir") | None => VolumeKind::Directory,
        Some(other) => {
            return Err(MicrosandboxError::InvalidConfig(format!(
                "invalid volume kind `{other}`"
            )));
        }
    };

    let quota_mib = match spec.get("quotaMib").and_then(Value::as_u64) {
        Some(v) => Some(u32::try_from(v).map_err(|_| {
            MicrosandboxError::InvalidConfig(format!("invalid quotaMib value: {v}"))
        })?),
        None => None,
    };
    let capacity_mib = match spec.get("sizeMib").and_then(Value::as_u64) {
        Some(v) => Some(u32::try_from(v).map_err(|_| {
            MicrosandboxError::InvalidConfig(format!("invalid sizeMib value: {v}"))
        })?),
        None => None,
    };

    let mut labels = Vec::new();
    if let Some(obj) = spec.get("labels").and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(val) = v.as_str() {
                labels.push((k.clone(), val.to_owned()));
            }
        }
    }

    Ok(VolumeConfig {
        name: name.to_owned(),
        kind,
        quota_mib,
        capacity_mib,
        labels,
    })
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
