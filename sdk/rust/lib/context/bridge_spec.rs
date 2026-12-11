//! Shared portable builder & spec translation for [`BridgeContext`] consumers
//! (`sdk/wasm` for `/web` and `sdk/uniffi` for Swift, Kotlin, and Dart).
//!
//! Translates the JSON builder contract emitted by web/mobile language wrappers
//! into real [`SandboxBuilder`], [`VolumeBuilder`], and [`NetworkPolicy`]
//! invocations so `sdk/rust` remains the single source of truth for defaults,
//! name/hostname validation, network policy validation, secret placeholders,
//! and structured error codes across every platform.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "net")]
use microsandbox_network::policy::{Action, DestinationGroup, NetworkPolicy};
use microsandbox_types::RlimitResource;
use serde_json::{Value, json};

use crate::context::Context;
use crate::sandbox::{PullPolicy, SandboxConfig, SecurityProfile};
use crate::size::SizeExt;
use crate::volume::{VolumeConfig, VolumeKind};
use crate::{LogLevel, MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Validate and parse a portable JSON [`NetworkPolicy`] specification using the
/// real `microsandbox-network` policy builder (RFC 2181 DNS validation, CIDR/IP
/// parsing, port-range ordering, ICMP direction checks).
#[cfg(feature = "net")]
pub fn parse_portable_network_policy(value: &Value) -> MicrosandboxResult<NetworkPolicy> {
    let mut builder = NetworkPolicy::builder();

    if let Some(action) = value.get("defaultEgress").and_then(Value::as_str) {
        builder = builder.default_egress(parse_policy_action(action)?);
    }
    if let Some(action) = value.get("defaultIngress").and_then(Value::as_str) {
        builder = builder.default_ingress(parse_policy_action(action)?);
    }

    if let Some(rules) = value.get("rules").and_then(Value::as_array) {
        for rule in rules {
            let direction = match rule.get("direction").and_then(Value::as_str) {
                None => "egress",
                Some(d @ ("egress" | "ingress" | "any")) => d,
                Some(other) => {
                    return Err(MicrosandboxError::InvalidConfig(format!(
                        "invalid network policy direction `{other}`"
                    )));
                }
            }
            .to_owned();

            let action = match rule.get("action").and_then(Value::as_str) {
                None => "allow",
                Some(a @ ("allow" | "deny")) => a,
                Some(other) => {
                    return Err(MicrosandboxError::InvalidConfig(format!(
                        "invalid network policy action `{other}`"
                    )));
                }
            }
            .to_owned();

            let mut protocols = Vec::new();
            if let Some(raw_protocols) = rule.get("protocols") {
                let arr = raw_protocols.as_array().ok_or_else(|| {
                    MicrosandboxError::InvalidConfig(
                        "network policy rule `protocols` must be an array".to_owned(),
                    )
                })?;
                for item in arr {
                    let proto = item.as_str().ok_or_else(|| {
                        MicrosandboxError::InvalidConfig(
                            "network policy protocol must be a string".to_owned(),
                        )
                    })?;
                    match proto {
                        "tcp" | "udp" | "icmpv4" | "icmpv6" => protocols.push(proto.to_owned()),
                        other => {
                            return Err(MicrosandboxError::InvalidConfig(format!(
                                "invalid network policy protocol `{other}`"
                            )));
                        }
                    }
                }
            }

            let mut ports = Vec::new();
            if let Some(raw_ports) = rule.get("ports") {
                let arr = raw_ports.as_array().ok_or_else(|| {
                    MicrosandboxError::InvalidConfig(
                        "network policy rule `ports` must be an array".to_owned(),
                    )
                })?;
                for p in arr {
                    let start = p
                        .get("start")
                        .and_then(Value::as_u64)
                        .and_then(|v| u16::try_from(v).ok())
                        .ok_or_else(|| {
                            MicrosandboxError::InvalidConfig(
                                "network policy port `start` must be a valid u16".to_owned(),
                            )
                        })?;
                    let end = p
                        .get("end")
                        .and_then(Value::as_u64)
                        .and_then(|v| u16::try_from(v).ok())
                        .ok_or_else(|| {
                            MicrosandboxError::InvalidConfig(
                                "network policy port `end` must be a valid u16".to_owned(),
                            )
                        })?;
                    if start == 0 || end == 0 || start > end {
                        return Err(MicrosandboxError::InvalidConfig(format!(
                            "invalid network policy port range {start}..={end}"
                        )));
                    }
                    ports.push((start, end));
                }
            }

            let dest = rule
                .get("destination")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let kind = match dest.get("kind").and_then(Value::as_str) {
                None => "any",
                Some(
                    k @ ("any" | "ip" | "cidr" | "domain" | "domainSuffix" | "domain_suffix"
                    | "group"),
                ) => k,
                Some(other) => {
                    return Err(MicrosandboxError::InvalidConfig(format!(
                        "invalid network policy destination kind `{other}`"
                    )));
                }
            };
            let group_kind = if kind == "group" {
                match dest.get("group").and_then(Value::as_str) {
                    Some(
                        g @ ("private" | "loopback" | "linkLocal" | "link_local" | "meta"
                        | "metadata" | "multicast" | "host" | "public" | "local"),
                    ) => Some(g.to_owned()),
                    Some(other) => {
                        return Err(MicrosandboxError::InvalidConfig(format!(
                            "invalid network policy destination group `{other}`"
                        )));
                    }
                    None => {
                        return Err(MicrosandboxError::InvalidConfig(
                            "network policy group destination requires `group` field".to_owned(),
                        ));
                    }
                }
            } else {
                None
            };

            builder = builder.rule(|r| {
                match direction.as_str() {
                    "ingress" => {
                        r.ingress();
                    }
                    "any" => {
                        r.any();
                    }
                    _ => {
                        r.egress();
                    }
                }
                for proto in &protocols {
                    match proto.as_str() {
                        "tcp" => {
                            r.tcp();
                        }
                        "udp" => {
                            r.udp();
                        }
                        "icmpv4" => {
                            r.icmpv4();
                        }
                        "icmpv6" => {
                            r.icmpv6();
                        }
                        _ => {}
                    }
                }
                for &(start, end) in &ports {
                    if start == end {
                        r.port(start);
                    } else {
                        r.port_range(start, end);
                    }
                }

                if action == "deny" {
                    if group_kind.as_deref() == Some("local") {
                        r.deny_local()
                    } else {
                        apply_rule_destination(r.deny(), kind, group_kind.as_deref(), &dest)
                    }
                } else if group_kind.as_deref() == Some("local") {
                    r.allow_local()
                } else {
                    apply_rule_destination(r.allow(), kind, group_kind.as_deref(), &dest)
                }
            });
        }
    }

    builder.build().map_err(MicrosandboxError::NetworkBuilder)
}

/// Build and validate a [`SandboxConfig`] from the portable JSON builder spec
/// used by `/web`, Swift, Kotlin, and Dart wrappers through the real
/// [`SandboxBuilder`](crate::sandbox::SandboxBuilder).
pub async fn build_portable_sandbox_config(
    ctx: Arc<dyn Context>,
    spec: &Value,
) -> MicrosandboxResult<SandboxConfig> {
    let name = spec
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| MicrosandboxError::InvalidConfig("sandbox name is required".to_owned()))?;
    crate::validate_sandbox_name(name)?;

    let mut builder = crate::sandbox::SandboxBuilder::for_context(ctx, name);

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

    if let Some(cpus) = spec.get("cpus").and_then(Value::as_u64) {
        let count = u8::try_from(cpus)
            .map_err(|_| MicrosandboxError::InvalidConfig(format!("invalid cpus value: {cpus}")))?;
        if count == 0 {
            return Err(MicrosandboxError::InvalidConfig(
                "cpus must be at least 1".to_owned(),
            ));
        }
        builder = builder.cpus(count);
    }
    if let Some(max_cpus) = spec.get("maxCpus").and_then(Value::as_u64) {
        let count = u8::try_from(max_cpus).map_err(|_| {
            MicrosandboxError::InvalidConfig(format!("invalid maxCpus value: {max_cpus}"))
        })?;
        builder = builder.max_cpus(count);
    }

    if let Some(mem) = spec.get("memoryMib").and_then(Value::as_u64) {
        let mib = u32::try_from(mem).map_err(|_| {
            MicrosandboxError::InvalidConfig(format!("invalid memoryMib value: {mem}"))
        })?;
        if mib == 0 {
            return Err(MicrosandboxError::InvalidConfig(
                "memoryMib must be at least 1".to_owned(),
            ));
        }
        builder = builder.memory(mib.mib());
    }
    if let Some(max_mem) = spec.get("maxMemoryMib").and_then(Value::as_u64) {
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
        for (k, v) in env_obj {
            if let Some(val) = v.as_str() {
                builder = builder.env(k, val);
            }
        }
    }
    if let Some(labels_obj) = spec.get("labels").and_then(Value::as_object) {
        for (k, v) in labels_obj {
            if let Some(val) = v.as_str() {
                builder = builder.label(k, val);
            }
        }
    }
    if let Some(rlimits) = spec.get("rlimits").and_then(Value::as_array) {
        for item in rlimits {
            if let Some(res_name) = item.get("resource").and_then(Value::as_str)
                && let Some(soft) = item.get("soft").and_then(Value::as_u64)
                && let Some(hard) = item.get("hard").and_then(Value::as_u64)
            {
                let resource = parse_rlimit_resource(res_name)?;
                builder = builder.rlimit_range(resource, soft, hard);
            }
        }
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
    if let Some(scripts) = spec.get("scripts").and_then(Value::as_object) {
        for (k, v) in scripts {
            if let Some(content) = v.as_str() {
                builder = builder.script(k, content);
            }
        }
    }

    if let Some(volumes) = spec.get("volumes").and_then(Value::as_array) {
        for vol in volumes {
            if let Some(guest) = vol.get("guest").and_then(Value::as_str) {
                let kind = vol.get("kind").and_then(Value::as_str).unwrap_or("tmpfs");
                let readonly = vol
                    .get("readonly")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let vol_name = vol.get("name").and_then(Value::as_str).map(str::to_owned);
                let host_path = vol.get("host").and_then(Value::as_str).map(str::to_owned);
                let size_mib = vol
                    .get("sizeMib")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok());

                builder = builder.volume(guest, move |mut m| {
                    m = match kind {
                        "named" => m.named(vol_name.unwrap_or_else(|| "volume".to_owned())),
                        "bind" => m.bind(host_path.unwrap_or_else(|| "/".to_owned())),
                        "tmpfs" => {
                            let mut t = m.tmpfs();
                            if let Some(sz) = size_mib {
                                t = t.size(sz.mib());
                            }
                            t
                        }
                        _ => m.tmpfs(),
                    };
                    if readonly {
                        m = m.readonly();
                    }
                    m
                });
            }
        }
    }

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
        builder = builder.log_level(parse_log_level(level)?);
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
    if let Some(secs) = spec.get("maxDurationSeconds").and_then(Value::as_u64) {
        builder = builder.max_duration(Duration::from_secs(secs));
    }
    if let Some(secs) = spec.get("idleTimeoutSeconds").and_then(Value::as_u64) {
        builder = builder.idle_timeout(Duration::from_secs(secs));
    }

    #[cfg(feature = "net")]
    if let Some(net) = spec.get("network").and_then(Value::as_object) {
        let enabled = net.get("enabled").and_then(Value::as_bool).unwrap_or(true);
        if !enabled {
            builder = builder.disable_network();
        } else {
            let parsed_policy = match net.get("policy") {
                Some(raw_policy) if !raw_policy.is_null() => {
                    Some(parse_portable_network_policy(raw_policy)?)
                }
                _ => None,
            };

            let ports = parse_ports(net.get("ports"))?;
            let max_tcp = net
                .get("maxTcpConnections")
                .and_then(Value::as_u64)
                .map(|v| v as usize);
            let max_udp = net
                .get("maxUdpConnections")
                .and_then(Value::as_u64)
                .map(|v| v as usize);
            let strict = net.get("strict").and_then(Value::as_bool).unwrap_or(false);
            let trust_host_cas = net
                .get("trustHostCAs")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let secrets_raw = net
                .get("secrets")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();

            builder = builder.network(move |mut nb| {
                nb = nb
                    .enabled(true)
                    .strict(strict)
                    .trust_host_cas(trust_host_cas);
                if let Some(policy) = parsed_policy {
                    nb = nb.policy(policy);
                }
                if let Some(v) = max_tcp {
                    nb = nb.max_tcp_connections(v);
                }
                if let Some(v) = max_udp {
                    nb = nb.max_udp_connections(v);
                }
                for port in ports {
                    nb = match (port.is_udp, port.bind) {
                        (true, Some(ip)) => nb.port_udp_bind(ip, port.host, port.guest),
                        (true, None) => nb.port_udp(port.host, port.guest),
                        (false, Some(ip)) => nb.port_bind(ip, port.host, port.guest),
                        (false, None) => nb.port(port.host, port.guest),
                    };
                }
                for sec in secrets_raw {
                    let env_var = sec
                        .get("envVar")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let value = sec
                        .get("value")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let placeholder = sec
                        .get("placeholder")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    let hosts: Vec<String> = sec
                        .get("allowedHosts")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_owned)
                                .collect()
                        })
                        .unwrap_or_default();
                    if !env_var.is_empty() {
                        nb = nb.secret(move |mut sb| {
                            sb = sb.env(env_var).value(value);
                            if let Some(ph) = placeholder {
                                sb = sb.placeholder(ph);
                            }
                            for h in hosts {
                                sb = sb.allow(h);
                            }
                            sb
                        });
                    }
                }
                nb
            });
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
    crate::volume::validate_volume_name(name)?;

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

/// Map a [`MicrosandboxError`] into a stable machine-readable error code shared
/// across `/web`, Swift, Kotlin, and Dart SDKs.
pub fn bridge_error_code(error: &MicrosandboxError) -> &'static str {
    match error {
        MicrosandboxError::InvalidConfig(_) | MicrosandboxError::InvalidWorkdir { .. } => {
            "INVALID_CONFIG"
        }
        MicrosandboxError::NoDefaultCommand => "NO_DEFAULT_COMMAND",
        MicrosandboxError::SandboxNotFound(_) => "SANDBOX_NOT_FOUND",
        MicrosandboxError::SandboxAlreadyExists(_) => "SANDBOX_ALREADY_EXISTS",
        MicrosandboxError::SandboxNotRunning(_) => "SANDBOX_NOT_RUNNING",
        #[cfg(feature = "local")]
        MicrosandboxError::BootStart { .. } => "BOOT_START",
        MicrosandboxError::AgentClient(_) => "AGENT_CLIENT",
        MicrosandboxError::ExecTimeout(_) => "EXEC_TIMEOUT",
        MicrosandboxError::ExecFailed(_) => "EXEC_FAILED",
        MicrosandboxError::VolumeNotFound(_) => "VOLUME_NOT_FOUND",
        MicrosandboxError::VolumeAlreadyExists(_) => "VOLUME_ALREADY_EXISTS",
        #[cfg(feature = "net")]
        MicrosandboxError::NetworkBuilder(_) => "NETWORK_BUILDER",
        MicrosandboxError::PatchFailed(_) => "PATCH_FAILED",
        MicrosandboxError::SnapshotNotFound(_) => "SNAPSHOT_NOT_FOUND",
        MicrosandboxError::SnapshotAlreadyExists(_) => "SNAPSHOT_ALREADY_EXISTS",
        MicrosandboxError::Unsupported { .. } => "UNSUPPORTED",
        _ => "MICROSANDBOX_ERROR",
    }
}

/// Serialize a [`MicrosandboxError`] as a structured JSON payload `{ code, message }`.
pub fn bridge_error_json(error: &MicrosandboxError) -> String {
    json!({
        "code": bridge_error_code(error),
        "message": error.to_string(),
    })
    .to_string()
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

#[cfg(feature = "net")]
fn apply_rule_destination<'a>(
    d: microsandbox_network::policy::RuleDestinationBuilder<'a>,
    kind: &str,
    group_kind: Option<&str>,
    dest: &Value,
) -> &'a mut microsandbox_network::policy::RuleBuilder {
    match kind {
        "ip" => d.ip(dest.get("ip").and_then(Value::as_str).unwrap_or_default()),
        "cidr" => d.cidr(dest.get("cidr").and_then(Value::as_str).unwrap_or_default()),
        "domain" => d.domain(
            dest.get("domain")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        ),
        "domainSuffix" | "domain_suffix" => d.domain_suffix(
            dest.get("suffix")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        ),
        "group" => match group_kind.unwrap_or("public") {
            "private" => d.group(DestinationGroup::Private),
            "loopback" => d.group(DestinationGroup::Loopback),
            "linkLocal" | "link_local" => d.group(DestinationGroup::LinkLocal),
            "meta" | "metadata" => d.group(DestinationGroup::Metadata),
            "multicast" => d.group(DestinationGroup::Multicast),
            "host" => d.group(DestinationGroup::Host),
            _ => d.group(DestinationGroup::Public),
        },
        _ => d.any(),
    }
}

#[cfg(feature = "net")]
fn parse_policy_action(raw: &str) -> MicrosandboxResult<Action> {
    match raw {
        "allow" => Ok(Action::Allow),
        "deny" => Ok(Action::Deny),
        other => Err(MicrosandboxError::InvalidConfig(format!(
            "invalid network policy action `{other}`"
        ))),
    }
}

#[cfg(feature = "net")]
struct ParsedPort {
    is_udp: bool,
    bind: Option<IpAddr>,
    host: u16,
    guest: u16,
}

#[cfg(feature = "net")]
fn parse_ports(raw: Option<&Value>) -> MicrosandboxResult<Vec<ParsedPort>> {
    let mut out = Vec::new();
    let Some(arr) = raw.and_then(Value::as_array) else {
        return Ok(out);
    };
    for item in arr {
        let is_udp = item.get("protocol").and_then(Value::as_str) == Some("udp");
        let host = item
            .get("host")
            .and_then(Value::as_u64)
            .and_then(|v| u16::try_from(v).ok())
            .ok_or_else(|| {
                MicrosandboxError::InvalidConfig("invalid published host port".to_owned())
            })?;
        let guest = item
            .get("guest")
            .and_then(Value::as_u64)
            .and_then(|v| u16::try_from(v).ok())
            .ok_or_else(|| {
                MicrosandboxError::InvalidConfig("invalid published guest port".to_owned())
            })?;
        let bind = match item.get("bind").and_then(Value::as_str) {
            Some(raw_ip) => Some(raw_ip.parse::<IpAddr>().map_err(|e| {
                MicrosandboxError::InvalidConfig(format!("invalid port bind IP `{raw_ip}`: {e}"))
            })?),
            None => None,
        };
        out.push(ParsedPort {
            is_udp,
            bind,
            host,
            guest,
        });
    }
    Ok(out)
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

fn parse_log_level(raw: &str) -> MicrosandboxResult<LogLevel> {
    match raw {
        "trace" => Ok(LogLevel::Trace),
        "debug" => Ok(LogLevel::Debug),
        "info" => Ok(LogLevel::Info),
        "warn" => Ok(LogLevel::Warn),
        "error" => Ok(LogLevel::Error),
        other => Err(MicrosandboxError::InvalidConfig(format!(
            "invalid log level `{other}`"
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
