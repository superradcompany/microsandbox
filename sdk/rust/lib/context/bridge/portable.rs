//! Canonical portable JSON serialization for [`SandboxConfig`].
//!
//! Emits the single cross-SDK camelCase transport document consumed by
//! `@microsandbox/wasm` (`WebViewRuntimeHost`), Swift, Kotlin, and Dart bridges
//! so execution, mount, network, secret, and lifecycle settings survive
//! `BridgeContext::create` without field loss.

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use microsandbox_types::{
    Action, Destination, DestinationGroup, Direction, DiskImageFormat, FlatClone, HostPattern,
    HttpDenyResponseFormat, NamedVolumeMode, NetworkPolicy, NetworkRateLimiterConfig, NetworkSpec,
    OutboundProxy, OwnedVolumeStorage, Patch, PortProtocol, Protocol, PullPolicy,
    RateLimiterConfig, RlimitResource, RootDisk, RootfsSource, SandboxLogLevel, SecretEntry,
    SecretSource, SecretViolationAction, SecurityProfile, VolumeKind, VolumeMount,
};
use serde_json::{Map, Value, json};

use crate::{MicrosandboxError, MicrosandboxResult, sandbox::SandboxConfig};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Serialize a validated [`SandboxConfig`] into the canonical portable camelCase
/// JSON contract consumed by WebView and mobile host bridges.
pub fn sandbox_config_to_portable_json(config: &SandboxConfig) -> MicrosandboxResult<Value> {
    let spec = &config.spec;
    let mut out = Map::new();

    out.insert("name".into(), json!(spec.name));
    if let Some(runtime) = &config.vm_backend {
        out.insert("runtime".into(), json!(runtime));
    }

    match &spec.image {
        RootfsSource::Oci(oci) => {
            out.insert("image".into(), json!(oci.reference));
            let mut img = Map::new();
            img.insert("kind".into(), json!("oci"));
            img.insert("reference".into(), json!(oci.reference));
            if let Some(root_disk) = &oci.root_disk {
                let rd = root_disk_to_json(root_disk);
                img.insert("rootDisk".into(), rd.clone());
                out.insert("rootDisk".into(), rd);
            }
            out.insert("imageConfig".into(), Value::Object(img));
        }
        RootfsSource::Bind { path, .. } => {
            out.insert(
                "imageConfig".into(),
                json!({ "kind": "bind", "path": path.to_string_lossy() }),
            );
        }
        RootfsSource::DiskImage {
            path,
            format,
            fstype,
        } => {
            let mut img = Map::new();
            img.insert("kind".into(), json!("disk"));
            img.insert("path".into(), json!(path.to_string_lossy()));
            img.insert("format".into(), json!(disk_format_label(*format)));
            if let Some(fs) = fstype {
                img.insert("fstype".into(), json!(fs));
            }
            out.insert("imageConfig".into(), Value::Object(img));
        }
    }

    out.insert("cpus".into(), json!(spec.resources.cpus));
    if spec.resources.max_cpus > 0 {
        out.insert("maxCpus".into(), json!(spec.resources.max_cpus));
    }
    out.insert("memoryMib".into(), json!(spec.resources.memory_mib));
    if spec.resources.max_memory_mib > 0 {
        out.insert("maxMemoryMib".into(), json!(spec.resources.max_memory_mib));
    }

    if let Some(hostname) = &spec.runtime.hostname {
        out.insert("hostname".into(), json!(hostname));
    }
    if let Some(workdir) = &spec.runtime.workdir {
        out.insert("workdir".into(), json!(workdir));
    }
    if let Some(shell) = &spec.runtime.shell {
        out.insert("shell".into(), json!(shell));
    }
    if let Some(user) = &spec.runtime.user {
        out.insert("user".into(), json!(user));
    }
    if let Some(entrypoint) = &spec.runtime.entrypoint {
        out.insert("entrypoint".into(), json!(entrypoint));
    }
    if let Some(cmd) = &spec.runtime.cmd {
        out.insert("cmd".into(), json!(cmd));
    }
    if let Some(init) = &spec.init {
        let init_env: Map<String, Value> = init
            .env
            .iter()
            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
            .collect();
        out.insert(
            "init".into(),
            json!({
                "cmd": init.cmd,
                "args": init.args,
                "env": init_env,
            }),
        );
    }
    if !spec.runtime.scripts.is_empty() {
        out.insert("scripts".into(), json!(spec.runtime.scripts));
    }
    if let Some(level) = spec.runtime.log_level {
        out.insert("logLevel".into(), json!(log_level_label(level)));
    }
    if spec.runtime.disable_metrics_sample {
        out.insert("metricsSampleIntervalMs".into(), Value::Null);
    } else if let Some(ms) = spec.runtime.metrics_sample_interval_ms {
        out.insert("metricsSampleIntervalMs".into(), json!(ms));
    }

    let env_map: Map<String, Value> = spec
        .env
        .iter()
        .map(|entry| (entry.key.clone(), Value::String(entry.value.clone())))
        .collect();
    out.insert("env".into(), Value::Object(env_map));
    out.insert("labels".into(), json!(spec.labels));

    let rlimits: Vec<Value> = spec
        .rlimits
        .iter()
        .map(|rl| {
            json!({
                "resource": rlimit_resource_label(rl.resource),
                "soft": rl.soft,
                "hard": rl.hard,
            })
        })
        .collect();
    out.insert("rlimits".into(), Value::Array(rlimits));

    let volumes: Vec<Value> = spec.mounts.iter().map(volume_mount_to_json).collect();
    out.insert("volumes".into(), Value::Array(volumes));

    if !spec.patches.is_empty() {
        let patches: Vec<Value> = spec.patches.iter().map(patch_to_json).collect();
        out.insert("patches".into(), Value::Array(patches));
    }

    out.insert("network".into(), network_spec_to_json(&spec.network)?);
    out.insert(
        "pullPolicy".into(),
        json!(pull_policy_label(spec.pull_policy)),
    );
    out.insert(
        "security".into(),
        json!(match spec.security_profile {
            SecurityProfile::Default => "default",
            SecurityProfile::Restricted => "restricted",
        }),
    );
    out.insert("ephemeral".into(), json!(spec.lifecycle.ephemeral));
    if let Some(secs) = spec.lifecycle.max_duration_secs {
        out.insert("maxDurationSeconds".into(), json!(secs));
    }
    if let Some(secs) = spec.lifecycle.idle_timeout_secs {
        out.insert("idleTimeoutSeconds".into(), json!(secs));
    }
    if config.records_network_policy_events() {
        let filters = serde_json::to_value(&config.network_event_recording).map_err(|err| {
            MicrosandboxError::InvalidConfig(format!("failed to serialize recordEvents: {err}"))
        })?;
        if let Value::Array(items) = filters {
            let selectors: Vec<Value> = items
                .into_iter()
                .map(|mut item| {
                    if let Value::Object(ref mut map) = item {
                        map.entry("category".to_owned())
                            .or_insert_with(|| Value::String("network".to_owned()));
                    }
                    item
                })
                .collect();
            out.insert("recordEvents".into(), Value::Array(selectors));
        }
    }
    out.insert("replace".into(), json!(config.replace_existing));
    if config.replace_existing {
        out.insert(
            "replaceTimeoutMs".into(),
            json!(config.replace_with_timeout.as_millis() as u64),
        );
    }

    Ok(Value::Object(out))
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

fn root_disk_to_json(root_disk: &RootDisk) -> Value {
    match root_disk {
        RootDisk::Managed { size_mib } => {
            let mut obj = Map::new();
            obj.insert("kind".into(), json!("disk"));
            if let Some(size) = size_mib {
                obj.insert("sizeMib".into(), json!(size));
            }
            Value::Object(obj)
        }
        RootDisk::Tmpfs { size_mib } => {
            let mut obj = Map::new();
            obj.insert("kind".into(), json!("tmpfs"));
            if let Some(size) = size_mib {
                obj.insert("sizeMib".into(), json!(size));
            }
            Value::Object(obj)
        }
        RootDisk::DiskImage {
            path,
            format,
            fstype,
        } => {
            let mut obj = Map::new();
            obj.insert("kind".into(), json!("disk"));
            obj.insert("path".into(), json!(path.to_string_lossy()));
            obj.insert("format".into(), json!(disk_format_label(*format)));
            if let Some(fs) = fstype {
                obj.insert("fstype".into(), json!(fs));
            }
            Value::Object(obj)
        }
        RootDisk::Flat {
            size_mib,
            fstype,
            clone,
        } => {
            let mut obj = Map::new();
            obj.insert("kind".into(), json!("flat"));
            if let Some(size) = size_mib {
                obj.insert("sizeMib".into(), json!(size));
            }
            if let Some(fs) = fstype {
                obj.insert("fstype".into(), json!(fs));
            }
            obj.insert(
                "cloneStrategy".into(),
                json!(match clone {
                    FlatClone::Auto => "auto",
                    FlatClone::Reflink => "reflink",
                    FlatClone::Copy => "copy",
                }),
            );
            Value::Object(obj)
        }
    }
}

fn volume_mount_to_json(mount: &VolumeMount) -> Value {
    let mut obj = Map::new();
    let (guest, opts) = match mount {
        VolumeMount::Bind {
            host,
            guest,
            options,
            quota_mib,
            ..
        } => {
            obj.insert("kind".into(), json!("bind"));
            obj.insert("host".into(), json!(host.to_string_lossy()));
            if let Some(quota) = quota_mib {
                obj.insert("quotaMib".into(), json!(quota));
            }
            (guest, options)
        }
        VolumeMount::Named {
            name,
            guest,
            create,
            options,
            ..
        } => {
            obj.insert("kind".into(), json!("named"));
            obj.insert("name".into(), json!(name));
            if let Some(spec) = create {
                let mode = match spec.mode {
                    NamedVolumeMode::Existing => "existing",
                    NamedVolumeMode::Create => "create",
                    NamedVolumeMode::EnsureExists => "ensure-exists",
                };
                obj.insert("namedMode".into(), json!(mode));
                obj.insert(
                    "namedKind".into(),
                    json!(match spec.kind {
                        VolumeKind::Directory => "dir",
                        VolumeKind::Disk => "disk",
                    }),
                );
                if let Some(quota) = spec.quota_mib {
                    obj.insert("quotaMib".into(), json!(quota));
                }
                if let Some(size) = spec.capacity_mib {
                    obj.insert("sizeMib".into(), json!(size));
                }
            } else {
                obj.insert("namedMode".into(), json!("existing"));
            }
            (guest, options)
        }
        VolumeMount::Owned {
            guest,
            storage,
            options,
            ..
        } => {
            obj.insert("kind".into(), json!("owned"));
            match storage {
                OwnedVolumeStorage::Directory { quota_mib } => {
                    obj.insert("ownedKind".into(), json!("dir"));
                    if let Some(quota) = quota_mib {
                        obj.insert("quotaMib".into(), json!(quota));
                    }
                }
                OwnedVolumeStorage::Disk { capacity_mib } => {
                    obj.insert("ownedKind".into(), json!("disk"));
                    obj.insert("sizeMib".into(), json!(capacity_mib));
                }
            }
            (guest, options)
        }
        VolumeMount::Tmpfs {
            guest,
            size_mib,
            options,
        } => {
            obj.insert("kind".into(), json!("tmpfs"));
            if let Some(size) = size_mib {
                obj.insert("sizeMib".into(), json!(size));
            }
            (guest, options)
        }
        VolumeMount::DiskImage {
            host,
            guest,
            format,
            fstype,
            options,
        } => {
            obj.insert("kind".into(), json!("disk"));
            obj.insert("host".into(), json!(host.to_string_lossy()));
            obj.insert("format".into(), json!(disk_format_label(*format)));
            if let Some(fs) = fstype {
                obj.insert("fstype".into(), json!(fs));
            }
            (guest, options)
        }
    };

    obj.insert("guest".into(), json!(guest));
    obj.insert("readonly".into(), json!(opts.readonly));
    obj.insert("noexec".into(), json!(opts.noexec));
    obj.insert("nosuid".into(), json!(opts.nosuid));
    obj.insert("nodev".into(), json!(opts.nodev));
    if let Some(uid) = opts.override_uid {
        obj.insert("overrideUid".into(), json!(uid));
    }
    if let Some(gid) = opts.override_gid {
        obj.insert("overrideGid".into(), json!(gid));
    }
    Value::Object(obj)
}

fn patch_to_json(patch: &Patch) -> Value {
    match patch {
        Patch::Text {
            path,
            content,
            mode,
            replace,
        } => {
            let mut obj = Map::new();
            obj.insert("kind".into(), json!("text"));
            obj.insert("path".into(), json!(path));
            obj.insert("content".into(), json!(content));
            if let Some(m) = mode {
                obj.insert("mode".into(), json!(m));
            }
            obj.insert("replace".into(), json!(replace));
            Value::Object(obj)
        }
        Patch::File {
            path,
            content,
            mode,
            replace,
        } => {
            let mut obj = Map::new();
            obj.insert("kind".into(), json!("file"));
            obj.insert("path".into(), json!(path));
            obj.insert(
                "contentBase64".into(),
                json!(BASE64_STANDARD.encode(content)),
            );
            if let Some(m) = mode {
                obj.insert("mode".into(), json!(m));
            }
            obj.insert("replace".into(), json!(replace));
            Value::Object(obj)
        }
        Patch::CopyFile {
            src,
            dst,
            mode,
            replace,
        } => {
            let mut obj = Map::new();
            obj.insert("kind".into(), json!("copyFile"));
            obj.insert("src".into(), json!(src.to_string_lossy()));
            obj.insert("dst".into(), json!(dst));
            if let Some(m) = mode {
                obj.insert("mode".into(), json!(m));
            }
            obj.insert("replace".into(), json!(replace));
            Value::Object(obj)
        }
        Patch::CopyDir { src, dst, replace } => json!({
            "kind": "copyDir",
            "src": src.to_string_lossy(),
            "dst": dst,
            "replace": replace,
        }),
        Patch::Symlink {
            target,
            link,
            replace,
        } => json!({
            "kind": "symlink",
            "target": target,
            "link": link,
            "replace": replace,
        }),
        Patch::Mkdir { path, mode } => {
            let mut obj = Map::new();
            obj.insert("kind".into(), json!("mkdir"));
            obj.insert("path".into(), json!(path));
            if let Some(m) = mode {
                obj.insert("mode".into(), json!(m));
            }
            Value::Object(obj)
        }
        Patch::Remove { path } => json!({ "kind": "remove", "path": path }),
        Patch::Append { path, content } => json!({
            "kind": "append",
            "path": path,
            "content": content,
        }),
    }
}

fn network_spec_to_json(net: &NetworkSpec) -> MicrosandboxResult<Value> {
    let mut obj = Map::new();
    obj.insert("enabled".into(), json!(net.enabled));
    obj.insert("strict".into(), json!(net.strict));
    obj.insert("trustHostCAs".into(), json!(net.trust_host_cas));

    let ports: Vec<Value> = net
        .ports
        .iter()
        .map(|p| {
            json!({
                "protocol": match p.protocol {
                    PortProtocol::Tcp => "tcp",
                    PortProtocol::Udp => "udp",
                },
                "bind": p.host_bind,
                "host": p.host_port,
                "guest": p.guest_port,
            })
        })
        .collect();
    obj.insert("ports".into(), Value::Array(ports));

    if let Some(policy) = &net.policy {
        obj.insert("policy".into(), policy_to_json(policy));
    }
    if let Some(dns) = &net.dns {
        obj.insert(
            "dns".into(),
            json!({
                "rebindProtection": dns.rebind_protection,
                "nameservers": dns.nameservers,
                "queryTimeoutMs": dns.query_timeout_ms,
            }),
        );
    }
    if let Some(tls) = &net.tls {
        obj.insert(
            "tls".into(),
            json!({
                "enabled": tls.enabled,
                "interceptedPorts": tls.intercepted_ports,
                "bypass": tls.bypass,
                "verifyUpstream": tls.verify_upstream,
                "blockQuic": tls.block_quic_on_intercept,
            }),
        );
    }

    let mut http = Map::new();
    http.insert("denyResponse".into(), json!(net.http.deny_response));
    http.insert(
        "denyResponseFormat".into(),
        json!(match net.http.deny_response_format {
            HttpDenyResponseFormat::Json => "json",
            HttpDenyResponseFormat::Text => "text",
        }),
    );
    if let Some(msg) = &net.http.deny_message {
        http.insert("denyMessage".into(), json!(msg));
    }
    if let Some(msg) = &net.http.network_deny_message {
        http.insert("networkDenyMessage".into(), json!(msg));
    }
    if let Some(msg) = &net.http.secret_deny_message {
        http.insert("secretDenyMessage".into(), json!(msg));
    }
    obj.insert("http".into(), Value::Object(http));

    let mut secrets = Vec::new();
    if let Some(cfg) = &net.secrets {
        secrets.extend(cfg.secrets.iter().map(secret_entry_to_json));
        if let Some(passthrough) = &cfg.passthrough_hosts
            && !passthrough.is_empty()
        {
            let hosts: Vec<Value> = passthrough
                .iter()
                .map(|pattern| {
                    Value::String(match pattern {
                        HostPattern::Exact(host) => host.clone(),
                        HostPattern::Wildcard(pat) => pat.clone(),
                        HostPattern::Any => "*".to_owned(),
                    })
                })
                .collect();
            obj.insert("secretPassthroughHosts".into(), Value::Array(hosts));
        }
        obj.insert(
            "secretViolationAction".into(),
            json!(violation_action_label(&cfg.violation_action)),
        );
    }
    obj.insert("secrets".into(), Value::Array(secrets));

    let default_nat64 = NetworkSpec::default().nat64_prefixes;
    if net.nat64_prefixes != default_nat64 {
        let keeps_defaults = default_nat64
            .iter()
            .all(|prefix| net.nat64_prefixes.contains(prefix));
        let custom: Vec<_> = net
            .nat64_prefixes
            .iter()
            .filter(|prefix| !default_nat64.contains(prefix))
            .collect();
        if keeps_defaults && custom.len() == 1 {
            obj.insert("nat64Prefix".into(), json!(custom[0].to_string()));
        } else if !keeps_defaults {
            return Err(MicrosandboxError::InvalidConfig(
                "portable bridge config cannot omit the default NAT64 prefix".to_owned(),
            ));
        } else {
            return Err(MicrosandboxError::InvalidConfig(
                "portable bridge config supports at most one custom nat64_prefix".to_owned(),
            ));
        }
    }

    if let Some(max_tcp) = net.max_tcp_connections {
        obj.insert("maxTcpConnections".into(), json!(max_tcp));
    }
    if let Some(max_udp) = net.max_udp_connections {
        obj.insert("maxUdpConnections".into(), json!(max_udp));
    }
    if let Some(max_in) = net.max_inbound_tcp_connections {
        obj.insert("maxInboundTcpConnections".into(), json!(max_in));
    }
    if let Some(q) = net.tcp_accept_queue_size {
        obj.insert("tcpAcceptQueueSize".into(), json!(q));
    }
    if let Some(limiter) = &net.rate_limiter {
        obj.insert("rateLimiter".into(), rate_limiter_to_json(limiter));
    }
    if let Some(proxy) = &net.outbound_proxy {
        obj.insert("proxy".into(), outbound_proxy_to_json(proxy));
    }

    Ok(Value::Object(obj))
}

fn secret_entry_to_json(entry: &SecretEntry) -> Value {
    let mut allowed_hosts = Vec::new();
    let mut allowed_host_patterns = Vec::new();
    let mut allow_any_host = false;
    for pattern in &entry.allowed_hosts {
        match pattern {
            HostPattern::Exact(host) => allowed_hosts.push(host.clone()),
            HostPattern::Wildcard(pat) => allowed_host_patterns.push(pat.clone()),
            HostPattern::Any => allow_any_host = true,
        }
    }
    let passthrough_hosts: Vec<String> = entry
        .passthrough_hosts
        .iter()
        .map(|pattern| match pattern {
            HostPattern::Exact(h) | HostPattern::Wildcard(h) => h.clone(),
            HostPattern::Any => "*".to_owned(),
        })
        .collect();

    let mut obj = Map::new();
    obj.insert("envVar".into(), json!(entry.env_var));
    obj.insert("value".into(), json!(entry.value.as_str()));
    obj.insert("placeholder".into(), json!(entry.placeholder));
    obj.insert("allowedHosts".into(), json!(allowed_hosts));
    obj.insert("allowedHostPatterns".into(), json!(allowed_host_patterns));
    obj.insert("allowAnyHost".into(), json!(allow_any_host));
    obj.insert("passthroughHosts".into(), json!(passthrough_hosts));
    if let Some(action) = &entry.violation_action {
        obj.insert(
            "violationAction".into(),
            json!(violation_action_label(action)),
        );
    }
    obj.insert(
        "requireTlsIdentity".into(),
        json!(entry.require_tls_identity),
    );
    obj.insert(
        "substitution".into(),
        json!({
            "headers": entry.substitution.headers,
            "headerFields": entry.substitution.header_fields,
            "query": entry.substitution.query,
            "body": entry.substitution.body,
        }),
    );
    Value::Object(obj)
}

fn policy_to_json(policy: &NetworkPolicy) -> Value {
    let rules: Vec<Value> = policy
        .rules
        .iter()
        .map(|rule| {
            let destination = match &rule.destination {
                Destination::Any => json!({ "kind": "any" }),
                Destination::Cidr(cidr) => json!({ "kind": "cidr", "cidr": cidr.to_string() }),
                Destination::Domain(domain) => json!({ "kind": "domain", "domain": domain }),
                Destination::DomainSuffix(suffix) => {
                    json!({ "kind": "domainSuffix", "suffix": suffix })
                }
                Destination::Group(group) => json!({
                    "kind": "group",
                    "group": match group {
                        DestinationGroup::Public => "public",
                        DestinationGroup::Loopback => "loopback",
                        DestinationGroup::Private => "private",
                        DestinationGroup::LinkLocal => "link-local",
                        DestinationGroup::Metadata => "metadata",
                        DestinationGroup::Multicast => "multicast",
                        DestinationGroup::Host => "host",
                    }
                }),
            };
            let protocols: Vec<&str> = rule
                .protocols
                .iter()
                .map(|p| match p {
                    Protocol::Tcp => "tcp",
                    Protocol::Udp => "udp",
                    Protocol::Icmpv4 => "icmpv4",
                    Protocol::Icmpv6 => "icmpv6",
                })
                .collect();
            let ports: Vec<Value> = rule
                .ports
                .iter()
                .map(|p| json!({ "start": p.start, "end": p.end }))
                .collect();
            json!({
                "direction": match rule.direction {
                    Direction::Egress => "egress",
                    Direction::Ingress => "ingress",
                    Direction::Any => "any",
                },
                "destination": destination,
                "protocols": protocols,
                "ports": ports,
                "action": action_label(rule.action),
            })
        })
        .collect();

    json!({
        "defaultEgress": action_label(policy.default_egress),
        "defaultIngress": action_label(policy.default_ingress),
        "rules": rules,
    })
}

fn rate_limiter_to_json(limiter: &NetworkRateLimiterConfig) -> Value {
    let bucket = |cfg: &RateLimiterConfig| {
        let mut out = Map::new();
        if let Some(bw) = &cfg.bandwidth {
            out.insert("bandwidthBytes".into(), json!(bw.size));
            out.insert("bandwidthRefillMs".into(), json!(bw.refill_time_ms));
            if bw.one_time_burst > 0 {
                out.insert("bandwidthBurstBytes".into(), json!(bw.one_time_burst));
            }
        }
        if let Some(ops) = &cfg.ops {
            out.insert("opsCount".into(), json!(ops.size));
            out.insert("opsRefillMs".into(), json!(ops.refill_time_ms));
            if ops.one_time_burst > 0 {
                out.insert("opsBurst".into(), json!(ops.one_time_burst));
            }
        }
        Value::Object(out)
    };
    let mut obj = Map::new();
    if let Some(egress) = &limiter.egress {
        obj.insert("egress".into(), bucket(egress));
    }
    if let Some(ingress) = &limiter.ingress {
        obj.insert("ingress".into(), bucket(ingress));
    }
    Value::Object(obj)
}

fn outbound_proxy_to_json(proxy: &OutboundProxy) -> Value {
    match proxy {
        OutboundProxy::HttpConnect {
            address,
            credentials,
        } => {
            let mut obj = Map::new();
            obj.insert("kind".into(), json!("httpConnect"));
            obj.insert("address".into(), json!(address));
            if let Some(creds) = credentials {
                obj.insert("username".into(), json!(creds.username));
                if let SecretSource::Env { var } = &creds.password {
                    obj.insert("passwordEnvVar".into(), json!(var));
                }
            }
            Value::Object(obj)
        }
        OutboundProxy::Socks4 { address, user_id } => {
            let mut obj = Map::new();
            obj.insert("kind".into(), json!("socks4"));
            obj.insert("address".into(), json!(address));
            if let Some(id) = user_id {
                obj.insert("userId".into(), json!(id));
            }
            Value::Object(obj)
        }
        OutboundProxy::Socks5 {
            address,
            credentials,
        } => {
            let mut obj = Map::new();
            obj.insert("kind".into(), json!("socks5"));
            obj.insert("address".into(), json!(address));
            if let Some(creds) = credentials {
                obj.insert("username".into(), json!(creds.username));
                if let SecretSource::Env { var } = &creds.password {
                    obj.insert("passwordEnvVar".into(), json!(var));
                }
            }
            Value::Object(obj)
        }
        other => serde_json::to_value(other).unwrap_or(Value::Null),
    }
}

fn action_label(action: Action) -> &'static str {
    match action {
        Action::Allow => "allow",
        Action::Deny => "deny",
    }
}

fn violation_action_label(action: &SecretViolationAction) -> &'static str {
    match action {
        SecretViolationAction::Block => "block",
        SecretViolationAction::BlockAndLog => "block-and-log",
        SecretViolationAction::BlockAndTerminate => "block-and-terminate",
    }
}

fn pull_policy_label(policy: PullPolicy) -> &'static str {
    match policy {
        PullPolicy::IfMissing => "if-missing",
        PullPolicy::Always => "always",
        PullPolicy::Never => "never",
    }
}

fn log_level_label(level: SandboxLogLevel) -> &'static str {
    match level {
        SandboxLogLevel::Error => "error",
        SandboxLogLevel::Warn => "warn",
        SandboxLogLevel::Info => "info",
        SandboxLogLevel::Debug => "debug",
        SandboxLogLevel::Trace => "trace",
    }
}

fn disk_format_label(format: DiskImageFormat) -> &'static str {
    match format {
        DiskImageFormat::Raw => "raw",
        DiskImageFormat::Qcow2 => "qcow2",
        DiskImageFormat::Vmdk => "vmdk",
    }
}

fn rlimit_resource_label(resource: RlimitResource) -> &'static str {
    match resource {
        RlimitResource::Cpu => "cpu",
        RlimitResource::Fsize => "fsize",
        RlimitResource::Data => "data",
        RlimitResource::Stack => "stack",
        RlimitResource::Core => "core",
        RlimitResource::Rss => "rss",
        RlimitResource::Nproc => "nproc",
        RlimitResource::Nofile => "nofile",
        RlimitResource::Memlock => "memlock",
        RlimitResource::As => "as",
        RlimitResource::Locks => "locks",
        RlimitResource::Sigpending => "sigpending",
        RlimitResource::Msgqueue => "msgqueue",
        RlimitResource::Nice => "nice",
        RlimitResource::Rtprio => "rtprio",
        RlimitResource::Rttime => "rttime",
    }
}
