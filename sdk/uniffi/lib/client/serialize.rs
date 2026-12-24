//! Portable JSON wire serialization for sandboxes, configs, snapshots, services, jobs, and fs entries.

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::sync::Arc;

use microsandbox::{
    Checkpoint, Context, ContextKind, JobInfo, SandboxConfig, Service, ServiceStatus, Snapshot,
    SnapshotScope,
    jobs::{JobOutputSource, JobState},
    sandbox::{FsEntryKind, RootfsSource, SandboxRecord, SandboxStatus, SecurityProfile},
};
use microsandbox_types::{
    Action, Destination, DestinationGroup, Direction, NetworkPolicy, OutboundProxy, Protocol,
    SandboxLogLevel, SecretSource,
    snapshot::{
        SnapshotState,
        saved_config::{SAVED_CONFIG_EXTENSION, SavedSandboxConfig},
    },
};
use serde_json::{Map, Value, json};

use crate::error::NativeBridgeError;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Map a [`SandboxStatus`] to its portable cross-SDK wire string.
pub(crate) fn sandbox_status_wire(status: SandboxStatus) -> &'static str {
    match status {
        SandboxStatus::Running => "running",
        SandboxStatus::Paused => "paused",
        SandboxStatus::Created => "created",
        SandboxStatus::Starting => "starting",
        SandboxStatus::Draining => "draining",
        SandboxStatus::Stopped => "stopped",
        SandboxStatus::Crashed => "crashed",
    }
}

/// Extract the active or persisted [`SandboxConfig`] from a [`SandboxRecord`].
pub(super) fn extract_sandbox_config(record: &SandboxRecord) -> Option<SandboxConfig> {
    record
        .active_config()
        .ok()
        .flatten()
        .or_else(|| record.config().ok())
}

/// Return the default runtime label (`"cloud"` or `"vm"`) for a [`ContextKind`].
pub(super) fn default_runtime_for_context(kind: ContextKind) -> &'static str {
    match kind {
        ContextKind::Remote => "cloud",
        ContextKind::Local => "vm",
    }
}

/// Serialize a [`SandboxRecord`] into a portable JSON `SandboxInfo` object.
pub(super) fn serialize_sandbox_record_info(record: &SandboxRecord, kind: ContextKind) -> Value {
    let name = record.name();
    let status = sandbox_status_wire(record.status_snapshot());
    let created_at = record
        .created_at()
        .map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string());

    if let Some(cfg) = extract_sandbox_config(record) {
        let runtime = cfg
            .vm_backend
            .as_deref()
            .unwrap_or_else(|| default_runtime_for_context(kind));
        let hostname = cfg.spec.runtime.hostname.as_deref().unwrap_or(name);
        return json!({
            "id": name,
            "name": name,
            "status": status,
            "runtime": runtime,
            "inWorker": false,
            "cpus": cfg.spec.resources.cpus,
            "memoryMib": cfg.spec.resources.memory_mib,
            "hostname": hostname,
            "labels": cfg.spec.labels,
            "createdAt": created_at,
        });
    }

    let raw = serde_json::from_str::<Value>(record.config_json()).ok();
    let runtime = raw
        .as_ref()
        .and_then(|v| v.get("runtime").and_then(Value::as_str))
        .unwrap_or_else(|| default_runtime_for_context(kind));
    let cpus = raw
        .as_ref()
        .and_then(|v| {
            v.get("cpus")
                .and_then(Value::as_u64)
                .or_else(|| v.pointer("/resources/vcpus").and_then(Value::as_u64))
                .or_else(|| v.pointer("/resources/cpus").and_then(Value::as_u64))
        })
        .unwrap_or(1);
    let memory_mib = raw
        .as_ref()
        .and_then(|v| {
            v.get("memoryMib")
                .and_then(Value::as_u64)
                .or_else(|| v.pointer("/resources/memory_mib").and_then(Value::as_u64))
        })
        .unwrap_or(256);
    let hostname = raw
        .as_ref()
        .and_then(|v| {
            v.get("hostname")
                .and_then(Value::as_str)
                .or_else(|| v.pointer("/runtime/hostname").and_then(Value::as_str))
        })
        .unwrap_or(name);
    let labels = raw
        .as_ref()
        .and_then(|v| v.get("labels"))
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));

    json!({
        "id": name,
        "name": name,
        "status": status,
        "runtime": runtime,
        "inWorker": false,
        "cpus": cpus,
        "memoryMib": memory_mib,
        "hostname": hostname,
        "labels": labels,
        "createdAt": created_at,
    })
}

/// Serialize a [`SandboxRecord`]'s active or persisted config into portable JSON `SandboxConfig`.
pub(super) fn serialize_sandbox_record_config(record: &SandboxRecord, kind: ContextKind) -> Value {
    if let Some(cfg) = extract_sandbox_config(record) {
        let quiet_logs = explicit_quiet_logs(record, &cfg);
        return serialize_sandbox_config_portable(&cfg, kind, quiet_logs);
    }

    if let Ok(Value::Object(mut map)) = serde_json::from_str::<Value>(record.config_json()) {
        map.entry("name".to_owned())
            .or_insert_with(|| Value::String(record.name().to_owned()));
        return Value::Object(map);
    }

    json!({
        "name": record.name(),
        "runtime": default_runtime_for_context(kind),
    })
}

/// Serialize a local snapshot group history into a JSON `SnapshotMetadata` object.
pub(super) async fn serialize_snapshot_group(
    ctx: &Arc<dyn Context>,
    group: &Snapshot,
) -> Result<Value, NativeBridgeError> {
    let info = group.inspect().await.map_err(NativeBridgeError::from)?;
    let source = info
        .source
        .as_ref()
        .map(|s| s.current_name.as_deref().unwrap_or(&s.recorded_name));

    if let Some(head) = group.head().await.map_err(NativeBridgeError::from)? {
        return Ok(serialize_checkpoint_metadata(ctx, &info.name, source, &head).await);
    }

    Ok(json!({
        "id": info.name,
        "group": info.name,
        "name": info.name,
        "sourceSandbox": source.unwrap_or(""),
        "sizeBytes": 0,
        "scope": "disk",
        "labels": {},
        "createdAt": "",
        "config": {
            "name": source.unwrap_or(&info.name),
            "image": "",
            "runtime": default_runtime_for_context(ctx.kind()),
        },
    }))
}

/// Serialize a [`Checkpoint`] into a portable JSON `SnapshotMetadata` object using its immutable manifest.
pub(super) async fn serialize_checkpoint_metadata(
    ctx: &Arc<dyn Context>,
    group: &str,
    source_sandbox: Option<&str>,
    checkpoint: &Checkpoint,
) -> Value {
    let checkpoint_id = checkpoint.id().to_string();
    let name = checkpoint.name().unwrap_or(&checkpoint_id).to_owned();
    let scope = match checkpoint.scope() {
        SnapshotScope::Full => "full",
        SnapshotScope::Disk => "disk",
    };
    let created_at = checkpoint
        .created_at()
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let labels = checkpoint.labels().await.unwrap_or_default();
    let manifest = checkpoint.manifest().await.ok();
    let source = source_sandbox
        .filter(|s| !s.is_empty())
        .or_else(|| {
            manifest
                .as_ref()
                .and_then(|m| m.capture.source_lineage.as_deref())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("");

    // Derive checkpoint config strictly from the immutable checkpoint manifest
    // so deleting/recreating a sandbox with the same name never alters existing
    // checkpoint metadata.
    let mut cfg_map = Map::new();
    cfg_map.insert(
        "name".to_owned(),
        Value::String(if source.is_empty() { group } else { source }.to_owned()),
    );
    cfg_map.insert(
        "image".to_owned(),
        Value::String(checkpoint.image_ref().to_owned()),
    );
    cfg_map.insert(
        "runtime".to_owned(),
        Value::String(default_runtime_for_context(ctx.kind()).to_owned()),
    );

    if let Some(manifest) = &manifest {
        if let SnapshotState::Checkpoint(cp) = &manifest.state {
            if let Some(vcpus) = cp.requirements_summary.get("vcpus").and_then(Value::as_u64) {
                cfg_map.insert("cpus".to_owned(), json!(vcpus));
            }
            if let Some(max_vcpus) = cp
                .requirements_summary
                .get("max_vcpus")
                .and_then(Value::as_u64)
            {
                cfg_map.insert("maxCpus".to_owned(), json!(max_vcpus));
            }
            if let Some(mem) = cp
                .requirements_summary
                .get("memory_mib")
                .and_then(Value::as_u64)
            {
                cfg_map.insert("memoryMib".to_owned(), json!(mem));
            }
            if let Some(max_mem) = cp
                .requirements_summary
                .get("max_memory_mib")
                .and_then(Value::as_u64)
            {
                cfg_map.insert("maxMemoryMib".to_owned(), json!(max_mem));
            }
        }

        if let Some(raw_saved) = manifest.extensions.get(SAVED_CONFIG_EXTENSION)
            && let Ok(saved) = serde_json::from_value::<SavedSandboxConfig>(raw_saved.clone())
        {
            if let Some(&cpus) = saved.active.resources.cpus.as_ref().and_then(|v| v.value()) {
                cfg_map.insert("cpus".to_owned(), json!(cpus));
            }
            if let Some(&max_cpus) = saved
                .active
                .resources
                .max_cpus
                .as_ref()
                .and_then(|v| v.value())
            {
                cfg_map.insert("maxCpus".to_owned(), json!(max_cpus));
            }
            if let Some(&mem) = saved
                .active
                .resources
                .memory_mib
                .as_ref()
                .and_then(|v| v.value())
            {
                cfg_map.insert("memoryMib".to_owned(), json!(mem));
            }
            if let Some(&max_mem) = saved
                .active
                .resources
                .max_memory_mib
                .as_ref()
                .and_then(|v| v.value())
            {
                cfg_map.insert("maxMemoryMib".to_owned(), json!(max_mem));
            }
            let mut net_map = Map::new();
            if let Some(&enabled) = saved
                .active
                .network
                .enabled
                .as_ref()
                .and_then(|v| v.value())
            {
                net_map.insert("enabled".to_owned(), Value::Bool(enabled));
            }
            if let Some(&strict) = saved.active.network.strict.as_ref().and_then(|v| v.value()) {
                net_map.insert("strict".to_owned(), Value::Bool(strict));
            }
            if !net_map.is_empty() {
                cfg_map.insert("network".to_owned(), Value::Object(net_map));
            }
        }
    }

    let reference_value = checkpoint.reference().value().to_owned();
    let id = if ctx.kind() == ContextKind::Remote {
        reference_value.as_str()
    } else {
        group
    };

    json!({
        "id": id,
        "checkpointId": checkpoint_id,
        "reference": reference_value,
        "imageRef": checkpoint.image_ref(),
        "group": group,
        "name": name,
        "sourceSandbox": source,
        "sizeBytes": checkpoint_stored_bytes(checkpoint),
        "scope": scope,
        "labels": labels,
        "createdAt": created_at,
        "config": Value::Object(cfg_map),
    })
}

/// Serialize a Cloud [`Service`] into a JSON `ServiceInfo` object.
pub(super) fn serialize_service(service: &Service) -> Value {
    let status = match service.status() {
        ServiceStatus::Enabled => "enabled",
        ServiceStatus::Disabled => "disabled",
        ServiceStatus::Detached => "detached",
        _ => "unknown",
    };
    let target = service.target().map(|t| {
        json!({
            "sandbox": t.sandbox,
            "port": t.port,
        })
    });
    json!({
        "slug": service.slug(),
        "url": service.url(),
        "status": status,
        "target": target,
        "createdAt": service.created_at().to_rfc3339(),
        "updatedAt": service.updated_at().to_rfc3339(),
    })
}

/// Serialize a detached [`JobInfo`] into its cross-SDK JSON representation.
pub(super) fn serialize_job_info(info: &JobInfo) -> Value {
    let state = match info.state {
        JobState::Starting => "starting",
        JobState::Running => "running",
        JobState::Exited => "exited",
        JobState::Failed => "failed",
        JobState::Lost => "lost",
        _ => "running",
    };
    json!({
        "id": info.id.to_string(),
        "runtimeBootId": info.runtime_boot_id,
        "command": info.command,
        "state": state,
        "tty": info.tty,
        "stdinClosed": info.stdin_closed,
        "pid": info.pid,
        "createdAt": info.created_at,
        "startedAt": info.started_at,
        "finishedAt": info.finished_at,
        "exitCode": info.exit_code,
        "timedOut": info.timed_out,
        "error": info.error.as_deref().or_else(|| info.failure.as_ref().map(|f| f.message.as_str())),
    })
}

/// Map a [`JobOutputSource`] to its portable wire string.
pub(super) fn job_source_wire(source: JobOutputSource) -> &'static str {
    match source {
        JobOutputSource::Stdout => "stdout",
        JobOutputSource::Stderr => "stderr",
        JobOutputSource::Output => "output",
        JobOutputSource::StdinError => "stdin_error",
    }
}

/// Map an [`FsEntryKind`] to its portable wire string.
pub(super) fn fs_kind_wire(kind: FsEntryKind) -> &'static str {
    match kind {
        FsEntryKind::File => "file",
        FsEntryKind::Directory => "directory",
        FsEntryKind::Symlink => "symlink",
        FsEntryKind::Other => "other",
    }
}

/// Return on-disk allocated bytes for a checkpoint when local, falling back to reported metadata size.
pub(super) fn checkpoint_stored_bytes(checkpoint: &Checkpoint) -> u64 {
    if let Ok(path) = checkpoint.path() {
        let allocated = path_size_bytes(path);
        if allocated > 0 {
            return allocated;
        }
    }
    checkpoint.size_bytes().unwrap_or(0)
}

fn rootfs_source_image_string(image: &RootfsSource) -> String {
    match image {
        RootfsSource::Oci(oci) => oci.reference.clone(),
        RootfsSource::Bind { path, .. } | RootfsSource::DiskImage { path, .. } => {
            path.to_string_lossy().into_owned()
        }
    }
}

fn explicit_quiet_logs(record: &SandboxRecord, cfg: &SandboxConfig) -> bool {
    if cfg.spec.runtime.log_level.is_some() {
        return false;
    }
    let Some(raw) = record
        .local_state()
        .and_then(|s| s.caller_config_overrides_json.as_deref())
    else {
        return false;
    };
    let Ok(parsed) = serde_json::from_str::<Value>(raw) else {
        return false;
    };
    parsed
        .pointer("/caller_config_overrides/spec/runtime/log_level")
        .or_else(|| parsed.pointer("/caller_config_overrides/runtime/log_level"))
        .is_some_and(Value::is_null)
}

fn serialize_policy_action(action: Action) -> &'static str {
    match action {
        Action::Allow => "allow",
        Action::Deny => "deny",
    }
}

fn serialize_network_policy_portable(policy: &NetworkPolicy) -> Value {
    let rules: Vec<Value> = policy
        .rules
        .iter()
        .map(|rule| {
            let direction = match rule.direction {
                Direction::Egress => "egress",
                Direction::Ingress => "ingress",
                Direction::Any => "any",
            };
            let destination = match &rule.destination {
                Destination::Any => json!({ "kind": "any" }),
                Destination::Cidr(net) => json!({ "kind": "cidr", "cidr": net.to_string() }),
                Destination::Domain(domain) => json!({ "kind": "domain", "domain": domain }),
                Destination::DomainSuffix(suffix) => {
                    json!({ "kind": "domainSuffix", "suffix": suffix })
                }
                Destination::Group(group) => {
                    let group_name = match group {
                        DestinationGroup::Public => "public",
                        DestinationGroup::Loopback => "loopback",
                        DestinationGroup::Private => "private",
                        DestinationGroup::LinkLocal => "link-local",
                        DestinationGroup::Metadata => "metadata",
                        DestinationGroup::Multicast => "multicast",
                        DestinationGroup::Host => "host",
                    };
                    json!({ "kind": "group", "group": group_name })
                }
            };
            let protocols: Vec<&'static str> = rule
                .protocols
                .iter()
                .map(|proto| match proto {
                    Protocol::Tcp => "tcp",
                    Protocol::Udp => "udp",
                    Protocol::Icmpv4 => "icmpv4",
                    Protocol::Icmpv6 => "icmpv6",
                })
                .collect();
            let ports: Vec<Value> = rule
                .ports
                .iter()
                .map(|range| json!({ "start": range.start, "end": range.end }))
                .collect();
            json!({
                "direction": direction,
                "destination": destination,
                "protocols": protocols,
                "ports": ports,
                "action": serialize_policy_action(rule.action),
            })
        })
        .collect();

    json!({
        "defaultEgress": serialize_policy_action(policy.default_egress),
        "defaultIngress": serialize_policy_action(policy.default_ingress),
        "rules": rules,
    })
}

fn secret_source_env_var(source: &SecretSource) -> Option<&str> {
    match source {
        SecretSource::Env { var } => Some(var.as_str()),
        _ => None,
    }
}

fn serialize_outbound_proxy_portable(proxy: &OutboundProxy) -> Value {
    match proxy {
        OutboundProxy::HttpConnect {
            address,
            credentials,
        } => {
            let mut map = Map::new();
            map.insert("kind".to_owned(), Value::String("httpConnect".to_owned()));
            map.insert("address".to_owned(), Value::String(address.clone()));
            if let Some(creds) = credentials {
                map.insert("username".to_owned(), Value::String(creds.username.clone()));
                if let Some(var) = secret_source_env_var(&creds.password) {
                    map.insert("passwordEnvVar".to_owned(), Value::String(var.to_owned()));
                }
            }
            Value::Object(map)
        }
        OutboundProxy::Socks4 { address, user_id } => {
            let mut map = Map::new();
            map.insert("kind".to_owned(), Value::String("socks4".to_owned()));
            map.insert("address".to_owned(), Value::String(address.clone()));
            if let Some(uid) = user_id {
                map.insert("userId".to_owned(), Value::String(uid.clone()));
            }
            Value::Object(map)
        }
        OutboundProxy::Socks5 {
            address,
            credentials,
        } => {
            let mut map = Map::new();
            map.insert("kind".to_owned(), Value::String("socks5".to_owned()));
            map.insert("address".to_owned(), Value::String(address.clone()));
            if let Some(creds) = credentials {
                map.insert("username".to_owned(), Value::String(creds.username.clone()));
                if let Some(var) = secret_source_env_var(&creds.password) {
                    map.insert("passwordEnvVar".to_owned(), Value::String(var.to_owned()));
                }
            }
            Value::Object(map)
        }
        _ => Value::Null,
    }
}

fn serialize_log_level(level: Option<SandboxLogLevel>) -> Option<&'static str> {
    level.map(|lvl| match lvl {
        SandboxLogLevel::Error => "error",
        SandboxLogLevel::Warn => "warn",
        SandboxLogLevel::Info => "info",
        SandboxLogLevel::Debug => "debug",
        SandboxLogLevel::Trace => "trace",
    })
}

fn serialize_sandbox_config_portable(
    cfg: &SandboxConfig,
    kind: ContextKind,
    quiet_logs: bool,
) -> Value {
    let runtime = cfg
        .vm_backend
        .as_deref()
        .unwrap_or_else(|| default_runtime_for_context(kind));
    let mut env_map = Map::new();
    for entry in &cfg.spec.env {
        env_map.insert(entry.key.clone(), Value::String(entry.value.clone()));
    }
    let security = match cfg.spec.security_profile {
        SecurityProfile::Restricted => "restricted",
        _ => "default",
    };

    let mut net_map = Map::new();
    net_map.insert("enabled".to_owned(), Value::Bool(cfg.spec.network.enabled));
    net_map.insert("strict".to_owned(), Value::Bool(cfg.spec.network.strict));
    net_map.insert(
        "trustHostCAs".to_owned(),
        Value::Bool(cfg.spec.network.trust_host_cas),
    );
    if let Some(policy) = &cfg.spec.network.policy {
        net_map.insert(
            "policy".to_owned(),
            serialize_network_policy_portable(policy),
        );
    }
    if let Some(proxy) = &cfg.spec.network.outbound_proxy {
        let serialized = serialize_outbound_proxy_portable(proxy);
        if !serialized.is_null() {
            net_map.insert("proxy".to_owned(), serialized);
        }
    }
    if let Some(max_tcp) = cfg.spec.network.max_tcp_connections {
        net_map.insert("maxTcpConnections".to_owned(), json!(max_tcp));
    }
    if let Some(max_udp) = cfg.spec.network.max_udp_connections {
        net_map.insert("maxUdpConnections".to_owned(), json!(max_udp));
    }
    if let Some(dns) = &cfg.spec.network.dns {
        net_map.insert(
            "dns".to_owned(),
            json!({
                "rebindProtection": dns.rebind_protection,
                "nameservers": dns.nameservers,
                "queryTimeoutMs": dns.query_timeout_ms,
            }),
        );
    }
    if let Some(tls) = &cfg.spec.network.tls {
        let upstream_ca_paths: Vec<String> = tls
            .upstream_ca_cert
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        let mut tls_map = Map::new();
        tls_map.insert("enabled".to_owned(), Value::Bool(tls.enabled));
        tls_map.insert("intercept".to_owned(), Value::Bool(tls.enabled));
        tls_map.insert("bypass".to_owned(), json!(tls.bypass));
        tls_map.insert(
            "verifyUpstream".to_owned(),
            Value::Bool(tls.verify_upstream),
        );
        tls_map.insert("interceptedPorts".to_owned(), json!(tls.intercepted_ports));
        tls_map.insert(
            "blockQuic".to_owned(),
            Value::Bool(tls.block_quic_on_intercept),
        );
        if !upstream_ca_paths.is_empty() {
            tls_map.insert("upstreamCaCertPaths".to_owned(), json!(upstream_ca_paths));
        }
        if let Some(path) = &tls.intercept_ca.cert_path {
            tls_map.insert(
                "interceptCaCertPath".to_owned(),
                Value::String(path.to_string_lossy().into_owned()),
            );
        }
        if let Some(path) = &tls.intercept_ca.key_path {
            tls_map.insert(
                "interceptCaKeyPath".to_owned(),
                Value::String(path.to_string_lossy().into_owned()),
            );
        }
        net_map.insert("tls".to_owned(), Value::Object(tls_map));
    }
    net_map.insert("secrets".to_owned(), json!([]));

    json!({
        "name": cfg.spec.name,
        "image": rootfs_source_image_string(&cfg.spec.image),
        "runtime": runtime,
        "cpus": cfg.spec.resources.cpus,
        "maxCpus": cfg.spec.resources.max_cpus,
        "memoryMib": cfg.spec.resources.memory_mib,
        "maxMemoryMib": cfg.spec.resources.max_memory_mib,
        "hostname": cfg.spec.runtime.hostname.as_deref().unwrap_or(&cfg.spec.name),
        "workdir": cfg.spec.runtime.workdir,
        "shell": cfg.spec.runtime.shell.as_deref().unwrap_or("/bin/sh"),
        "user": cfg.spec.runtime.user,
        "env": Value::Object(env_map),
        "labels": cfg.spec.labels,
        "rlimits": [],
        "entrypoint": cfg.spec.runtime.entrypoint,
        "cmd": cfg.spec.runtime.cmd,
        "scripts": cfg.spec.runtime.scripts,
        "patches": [],
        "volumes": [],
        "network": Value::Object(net_map),
        "security": security,
        "logLevel": serialize_log_level(cfg.spec.runtime.log_level),
        "quietLogs": quiet_logs,
        "ephemeral": cfg.spec.lifecycle.ephemeral,
        "metricsSampleIntervalMs": cfg.spec.runtime.metrics_sample_interval_ms,
        "metricsSampleDisabled": cfg.spec.runtime.disable_metrics_sample,
        "replace": false,
        "maxDurationSeconds": cfg.spec.lifecycle.max_duration_secs,
        "idleTimeoutSeconds": cfg.spec.lifecycle.idle_timeout_secs,
    })
}

/// Recursively compute allocated disk usage for a local checkpoint path without following symlinks.
fn path_size_bytes(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.is_file() {
        #[cfg(unix)]
        {
            return meta.blocks().saturating_mul(512);
        }
        #[cfg(not(unix))]
        {
            return meta.len();
        }
    }
    if !meta.is_dir() {
        return 0;
    }
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    entries
        .flatten()
        .map(|entry| path_size_bytes(&entry.path()))
        .sum()
}
