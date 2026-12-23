//! Shared portable builder & spec translation for [`BridgeContext`](super::BridgeContext) consumers
//! (`sdk/wasm` for `/web` and `sdk/uniffi` for Swift, Kotlin, and Dart).
//!
//! Translates the JSON builder contract emitted by web/mobile language wrappers
//! into real [`SandboxBuilder`], [`VolumeBuilder`](crate::volume::VolumeBuilder), and
//! [`NetworkPolicy`] invocations so `sdk/rust` remains the single source of truth for defaults,
//! name/hostname validation, network policy validation, secret placeholders,
//! and structured error codes across every platform.

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "net")]
use microsandbox_network::builder::NetworkBuilder;
#[cfg(feature = "net")]
use microsandbox_network::policy::{
    Action, DestinationGroup, NetworkPolicy, RuleBuilder, RuleDestinationBuilder,
};
use microsandbox_protocol::{AGENT_BACKEND_VM, AGENT_BACKEND_WASM};
use microsandbox_types::RlimitResource;
use serde_json::{Value, json};

#[cfg(feature = "net")]
use super::network::parse_portable_network_config;
use crate::config::AGENT_BACKEND_AUTO;
use crate::context::Context;
use crate::sandbox::exec::Rlimit;
use crate::sandbox::{PullPolicy, SandboxBuilder, SandboxConfig, SecurityProfile};
use crate::size::SizeExt;
use crate::volume::{VolumeConfig, VolumeKind, validate_volume_name};
use crate::{LogLevel, MicrosandboxError, MicrosandboxResult, validate_sandbox_name};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[cfg(feature = "net")]
struct ParsedPolicyRule<'a> {
    direction: &'static str,
    action: &'static str,
    protocols: Vec<&'static str>,
    ports: Vec<(u16, u16)>,
    destination: Value,
    kind: &'a str,
    group_kind: Option<&'a str>,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Validate and parse a portable JSON [`NetworkPolicy`] specification using the
/// real `microsandbox-network` policy builder (RFC 2181 DNS validation, CIDR/IP
/// parsing, port-range ordering, ICMP direction checks).
#[cfg(feature = "net")]
pub fn parse_portable_network_policy(value: &Value) -> MicrosandboxResult<NetworkPolicy> {
    if !value.is_object() {
        return Err(MicrosandboxError::InvalidConfig(
            "network policy must be a JSON object".to_owned(),
        ));
    }

    let mut builder = NetworkPolicy::builder();

    if let Some(raw_egress) = value.get("defaultEgress").filter(|v| !v.is_null()) {
        let action = raw_egress.as_str().ok_or_else(|| {
            MicrosandboxError::InvalidConfig(
                "network policy `defaultEgress` must be a string".to_owned(),
            )
        })?;
        builder = builder.default_egress(parse_policy_action(action)?);
    }

    if let Some(raw_ingress) = value.get("defaultIngress").filter(|v| !v.is_null()) {
        let action = raw_ingress.as_str().ok_or_else(|| {
            MicrosandboxError::InvalidConfig(
                "network policy `defaultIngress` must be a string".to_owned(),
            )
        })?;
        builder = builder.default_ingress(parse_policy_action(action)?);
    }

    if let Some(raw_rules) = value.get("rules").filter(|v| !v.is_null()) {
        let rules = raw_rules.as_array().ok_or_else(|| {
            MicrosandboxError::InvalidConfig("network policy `rules` must be an array".to_owned())
        })?;
        for rule in rules {
            let parsed = parse_policy_rule(rule)?;
            builder = builder.rule(|r| apply_parsed_policy_rule(r, &parsed));
        }
    }

    builder.build().map_err(MicrosandboxError::NetworkBuilder)
}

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

    if let Some(raw_rlimits) = spec.get("rlimits").and_then(Value::as_array) {
        let mut rlimits = Vec::with_capacity(raw_rlimits.len());
        for item in raw_rlimits {
            if let Some(res_name) = item.get("resource").and_then(Value::as_str)
                && let Some(soft) = item.get("soft").and_then(Value::as_u64)
                && let Some(hard) = item.get("hard").and_then(Value::as_u64)
            {
                let resource = parse_rlimit_resource(res_name)?;
                rlimits.push(Rlimit {
                    resource,
                    soft,
                    hard,
                });
            }
        }
        builder = builder.rlimits(rlimits);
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

    if let Some(volumes) = spec.get("volumes").and_then(Value::as_array) {
        for vol in volumes {
            let Some(guest) = vol.get("guest").and_then(Value::as_str) else {
                continue;
            };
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

#[cfg(feature = "net")]
fn parse_policy_rule(rule: &Value) -> MicrosandboxResult<ParsedPolicyRule<'_>> {
    if !rule.is_object() {
        return Err(MicrosandboxError::InvalidConfig(
            "network policy rule must be a JSON object".to_owned(),
        ));
    }

    let direction = match rule.get("direction").filter(|v| !v.is_null()) {
        None => "egress",
        Some(raw) => match raw.as_str() {
            Some("egress") => "egress",
            Some("ingress") => "ingress",
            Some("any") => "any",
            Some(other) => {
                return Err(MicrosandboxError::InvalidConfig(format!(
                    "invalid network policy direction `{other}`"
                )));
            }
            None => {
                return Err(MicrosandboxError::InvalidConfig(
                    "network policy rule `direction` must be a string".to_owned(),
                ));
            }
        },
    };

    let action = match rule.get("action").filter(|v| !v.is_null()) {
        None => "allow",
        Some(raw) => match raw.as_str() {
            Some("allow") => "allow",
            Some("deny") => "deny",
            Some(other) => {
                return Err(MicrosandboxError::InvalidConfig(format!(
                    "invalid network policy action `{other}`"
                )));
            }
            None => {
                return Err(MicrosandboxError::InvalidConfig(
                    "network policy rule `action` must be a string".to_owned(),
                ));
            }
        },
    };

    let protocols = parse_policy_protocols(rule)?;
    let ports = parse_policy_ports(rule)?;

    let destination = rule
        .get("destination")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let kind = match rule
        .get("destination")
        .and_then(|d| d.get("kind"))
        .and_then(Value::as_str)
    {
        None => "any",
        Some(
            k @ ("any" | "ip" | "cidr" | "domain" | "domainSuffix" | "domain_suffix" | "group"),
        ) => k,
        Some(other) => {
            return Err(MicrosandboxError::InvalidConfig(format!(
                "invalid network policy destination kind `{other}`"
            )));
        }
    };

    let group_kind = if kind == "group" {
        match rule
            .get("destination")
            .and_then(|d| d.get("group"))
            .and_then(Value::as_str)
        {
            Some(
                g @ ("private" | "loopback" | "linkLocal" | "link_local" | "meta" | "metadata"
                | "multicast" | "host" | "public" | "local"),
            ) => Some(g),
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

    Ok(ParsedPolicyRule {
        direction,
        action,
        protocols,
        ports,
        destination,
        kind,
        group_kind,
    })
}

#[cfg(feature = "net")]
fn parse_policy_protocols(rule: &Value) -> MicrosandboxResult<Vec<&'static str>> {
    let Some(raw_protocols) = rule.get("protocols") else {
        return Ok(Vec::new());
    };
    let arr = raw_protocols.as_array().ok_or_else(|| {
        MicrosandboxError::InvalidConfig(
            "network policy rule `protocols` must be an array".to_owned(),
        )
    })?;

    let mut protocols = Vec::with_capacity(arr.len());
    for item in arr {
        let proto = item.as_str().ok_or_else(|| {
            MicrosandboxError::InvalidConfig("network policy protocol must be a string".to_owned())
        })?;
        match proto {
            "tcp" => protocols.push("tcp"),
            "udp" => protocols.push("udp"),
            "icmpv4" => protocols.push("icmpv4"),
            "icmpv6" => protocols.push("icmpv6"),
            other => {
                return Err(MicrosandboxError::InvalidConfig(format!(
                    "invalid network policy protocol `{other}`"
                )));
            }
        }
    }

    Ok(protocols)
}

#[cfg(feature = "net")]
fn parse_policy_ports(rule: &Value) -> MicrosandboxResult<Vec<(u16, u16)>> {
    let Some(raw_ports) = rule.get("ports") else {
        return Ok(Vec::new());
    };
    let arr = raw_ports.as_array().ok_or_else(|| {
        MicrosandboxError::InvalidConfig("network policy rule `ports` must be an array".to_owned())
    })?;

    let mut ports = Vec::with_capacity(arr.len());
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

    Ok(ports)
}

#[cfg(feature = "net")]
fn apply_parsed_policy_rule<'a>(
    r: &'a mut RuleBuilder,
    parsed: &ParsedPolicyRule<'_>,
) -> &'a mut RuleBuilder {
    match parsed.direction {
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

    for &proto in &parsed.protocols {
        match proto {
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

    for &(start, end) in &parsed.ports {
        if start == end {
            r.port(start);
        } else {
            r.port_range(start, end);
        }
    }

    if parsed.action == "deny" {
        if parsed.group_kind == Some("local") {
            r.deny_local()
        } else {
            apply_rule_destination(
                r.deny(),
                parsed.kind,
                parsed.group_kind,
                &parsed.destination,
            )
        }
    } else if parsed.group_kind == Some("local") {
        r.allow_local()
    } else {
        apply_rule_destination(
            r.allow(),
            parsed.kind,
            parsed.group_kind,
            &parsed.destination,
        )
    }
}

#[cfg(feature = "net")]
fn apply_rule_destination<'a>(
    d: RuleDestinationBuilder<'a>,
    kind: &str,
    group_kind: Option<&str>,
    dest: &Value,
) -> &'a mut RuleBuilder {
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
