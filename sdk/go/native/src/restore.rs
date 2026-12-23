//! Dedicated restore entry point; unknown creation options are rejected at the FFI boundary.

use std::collections::HashMap;
use std::os::raw::{c_char, c_uchar};

use microsandbox::Sandbox;
use microsandbox::sandbox::{ExternalMountRestorePolicy, RestoreBuilder};

use super::{
    CustomNetworkPolicy, FfiError, MountSpec, PortBindingOpts, VsockRouteOpts, cstr,
    parse_custom_network_policy, parse_log_level, parse_security_profile, register, run_c,
    volume_mount,
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RestoreOptions {
    context_handle: Option<u64>,
    snapshot: String,
    pull_policy: Option<String>,
    snapshot_reference_kind: Option<String>,
    mode: Option<String>,
    supervisor_start_policy: Option<String>,
    cpus: Option<u8>,
    memory_mib: Option<u32>,
    max_cpus: Option<u8>,
    max_memory_mib: Option<u32>,
    labels: Option<HashMap<String, String>>,
    workdir: Option<String>,
    shell: Option<String>,
    entrypoint: Option<Vec<String>>,
    cmd: Option<Vec<String>>,
    env: Option<HashMap<String, String>>,
    init: Option<super::InitOpts>,
    hostname: Option<String>,
    proxy: Option<super::OutboundProxyOpts>,
    #[serde(default, deserialize_with = "deserialize_network_policy")]
    network_policy: Option<CustomNetworkPolicy>,
    #[serde(alias = "max_connections")]
    max_tcp_connections: Option<usize>,
    max_udp_connections: Option<usize>,
    dns_rebind_protection: Option<bool>,
    #[serde(default)]
    disable_network: bool,
    security_profile: Option<String>,
    guest_clock: Option<microsandbox::sandbox::GuestClockPolicy>,
    max_duration_secs: Option<u64>,
    idle_timeout_secs: Option<u64>,
    pub(super) creation_progress: Option<u64>,
    #[serde(default)]
    forked: bool,
    #[serde(default)]
    disk_only: bool,
    snapshot_base: Option<String>,
    user: Option<String>,
    log_level: Option<String>,
    record_events: Option<Vec<microsandbox::logs::EventCategory>>,
    record_event_filters: Option<Vec<microsandbox::logs::EventRecordingSelector>>,
    external_mount_policy: Option<ExternalMountRestorePolicy>,
    #[serde(default)]
    dangerously_inherit_resources: bool,
    #[serde(default)]
    allow_missing_resources: bool,
    #[serde(default)]
    volumes: HashMap<String, MountSpec>,
    #[serde(default)]
    captured_volumes: Vec<String>,
    #[serde(default)]
    ports: Vec<PortBindingOpts>,
    tcp_accept_queue_size: Option<u32>,
    max_inbound_tcp_connections: Option<usize>,
    #[serde(default)]
    vsock: Vec<VsockRouteOpts>,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Keep the shared rule parser, but reject broad network fields at the restore boundary.
fn deserialize_network_policy<'de, D>(
    deserializer: D,
) -> Result<Option<CustomNetworkPolicy>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::{Deserialize, de::Error};

    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    value
        .map(|value| {
            let fields = value
                .as_object()
                .ok_or_else(|| D::Error::custom("restore network policy must be an object"))?;
            if fields
                .keys()
                .any(|key| !matches!(key.as_str(), "default_egress" | "default_ingress" | "rules"))
            {
                return Err(D::Error::custom(
                    "restore network policy accepts only default actions and rules",
                ));
            }
            serde_json::from_value(value).map_err(D::Error::custom)
        })
        .transpose()
}

pub(super) fn builder(name: String, opts: &RestoreOptions) -> Result<RestoreBuilder, FfiError> {
    let reference = super::parse_snapshot_reference(
        opts.snapshot.clone(),
        opts.snapshot_reference_kind.as_deref().unwrap_or(""),
    )?;
    let context = match opts.context_handle {
        Some(handle) => super::context::get(handle)?,
        None => microsandbox::context::configured_context(),
    };
    let mut builder = Sandbox::ctx(context.as_ref())
        .restore_ref(reference)
        .name(name);
    // Preserve omission for global policy; a start policy explicitly requests supervision.
    if opts.mode.is_some() || opts.supervisor_start_policy.is_some() {
        builder = match opts.mode.as_deref().unwrap_or("supervised") {
            "direct" if opts.supervisor_start_policy.is_some() => {
                return Err(FfiError::invalid_argument(
                    "supervisor_start_policy is only valid in supervised mode",
                ));
            }
            "direct" => builder.mode(|mode| mode.direct()),
            "supervised" => {
                let policy = opts
                    .supervisor_start_policy
                    .as_deref()
                    .unwrap_or("autostart");
                if !matches!(policy, "autostart" | "require_running") {
                    return Err(FfiError::invalid_argument(
                        "supervisor_start_policy must be autostart or require_running",
                    ));
                }
                builder.mode(|mode| {
                    let supervised = mode.supervised();
                    if policy == "require_running" {
                        supervised.require_running()
                    } else {
                        supervised
                    }
                })
            }
            _ => {
                return Err(FfiError::invalid_argument(
                    "mode must be supervised or direct",
                ));
            }
        };
    }
    if let Some(cpus) = opts.cpus {
        builder = builder.cpus(cpus);
    }
    if let Some(memory) = opts.memory_mib {
        builder = builder.memory(memory);
    }
    if let Some(max_cpus) = opts.max_cpus {
        builder = builder.max_cpus(max_cpus);
    }
    if let Some(max_memory) = opts.max_memory_mib {
        builder = builder.max_memory(max_memory);
    }
    if let Some(labels) = &opts.labels {
        builder = builder.labels(labels);
    }
    if let Some(value) = &opts.workdir {
        builder = builder.workdir(value);
    }
    if let Some(value) = &opts.shell {
        builder = builder.shell(value);
    }
    if let Some(value) = &opts.entrypoint {
        builder = builder.entrypoint(value);
    }
    if let Some(value) = &opts.cmd {
        builder = builder.cmd(value);
    }
    if let Some(value) = &opts.env {
        builder = builder.envs(value);
    }
    if let Some(init) = &opts.init {
        builder = builder.init_with(&init.cmd, |options| {
            options.args(init.args.clone()).envs(init.env.clone())
        });
    }
    if let Some(hostname) = &opts.hostname {
        builder = builder.hostname(hostname);
    }
    if let Some(policy) = &opts.pull_policy {
        builder = builder.pull_policy(super::parse_pull_policy(policy)?);
    }
    if let Some(proxy) = opts.proxy.clone() {
        let credentials = super::proxy_credentials(&proxy)?;
        builder = match proxy.protocol.as_str() {
            "http_connect" => builder.proxy(move |p| {
                let proxy_builder = p.http_connect(proxy.address);
                match credentials {
                    Some((username, password)) => proxy_builder.credentials(username, password),
                    None => proxy_builder,
                }
            }),
            "socks4" => builder.proxy(move |p| {
                let proxy_builder = p.socks4(proxy.address);
                match proxy.user_id {
                    Some(user_id) => proxy_builder.user_id(user_id),
                    None => proxy_builder,
                }
            }),
            "socks5" => builder.proxy(move |p| {
                let proxy_builder = p.socks5(proxy.address);
                match credentials {
                    Some((username, password)) => proxy_builder.credentials(username, password),
                    None => proxy_builder,
                }
            }),
            protocol => {
                return Err(FfiError::invalid_argument(format!(
                    "unsupported outbound proxy protocol {protocol:?}"
                )));
            }
        };
    }
    if let Some(policy) = &opts.network_policy {
        builder = builder.network_policy(parse_custom_network_policy(policy, Vec::new())?);
    }
    if let Some(count) = opts.max_tcp_connections {
        builder = builder.max_tcp_connections(count);
    }
    if let Some(count) = opts.max_udp_connections {
        builder = builder.max_udp_connections(count);
    }
    if let Some(enabled) = opts.dns_rebind_protection {
        builder = builder.network(|network| network.dns_rebind_protection(enabled));
    }
    if opts.disable_network {
        builder = builder.disable_network();
    }
    if let Some(profile) = &opts.security_profile {
        builder = builder.security(parse_security_profile(profile)?);
    }
    if let Some(policy) = opts.guest_clock {
        builder = builder.guest_clock(policy);
    }
    if let Some(seconds) = opts.max_duration_secs {
        builder = builder.max_duration(std::time::Duration::from_secs(seconds));
    }
    if let Some(seconds) = opts.idle_timeout_secs {
        builder = builder.idle_timeout(std::time::Duration::from_secs(seconds));
    }
    if opts.forked {
        builder = builder.cow_memory();
    }
    if opts.disk_only {
        builder = builder.disk_only();
    }
    if let Some(base) = &opts.snapshot_base {
        builder = builder.snapshot_base(base);
    }
    if let Some(user) = &opts.user {
        builder = builder.user(user);
    }
    if let Some(level) = &opts.log_level {
        builder = builder.log_level(parse_log_level(level)?);
    }
    if opts.record_events.is_some() && opts.record_event_filters.is_some() {
        return Err(FfiError::invalid_argument(
            "record_events and record_event_filters are mutually exclusive",
        ));
    }
    if let Some(filters) = &opts.record_event_filters {
        builder = builder.record_event_filters(filters.iter().cloned());
    }
    if let Some(categories) = &opts.record_events {
        builder = builder.record_events(categories.iter().copied());
    }
    if let Some(policy) = opts.external_mount_policy {
        builder = builder.external_mount_policy(policy);
    }
    if opts.dangerously_inherit_resources {
        builder = builder.dangerously_inherit_resources();
    }
    if opts.allow_missing_resources {
        builder = builder.allow_missing_resources();
    }
    for (guest, spec) in &opts.volumes {
        let mount = volume_mount(guest, spec)?;
        builder = builder.volume(guest, |_| mount);
    }
    for guest in &opts.captured_volumes {
        builder = builder.volume(guest, |m| m.captured());
    }
    for port in &opts.ports {
        let bind = port
            .bind
            .parse()
            .map_err(|_| FfiError::invalid_argument("invalid restore bind address"))?;
        builder = match port.protocol.as_str() {
            "tcp" => builder.port_bind(bind, port.host_port, port.guest_port),
            "udp" => builder.port_udp_bind(bind, port.host_port, port.guest_port),
            _ => return Err(FfiError::invalid_argument("invalid restore port protocol")),
        };
    }
    if let Some(value) = opts.max_inbound_tcp_connections {
        builder = builder.max_inbound_tcp_connections(value);
    }
    if let Some(size) = opts.tcp_accept_queue_size {
        builder = builder.tcp_accept_queue_size(size);
    }
    for route in &opts.vsock {
        builder = match route.socket_type.as_str() {
            "stream" => builder.vsock(&route.host_socket, route.port),
            "dgram" => builder.vsock_dgram(&route.host_socket, route.port),
            _ => {
                return Err(FfiError::invalid_argument(
                    "invalid restore vsock socket type",
                ));
            }
        };
    }
    Ok(builder)
}

/// Restore a detached sandbox through a dedicated C entry point.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn msb_sandbox_restore(
    cancel_id: u64,
    name: *const c_char,
    opts_json: *const c_char,
    buf: *mut c_uchar,
    buf_len: usize,
) -> *mut c_char {
    run_c(cancel_id, buf, buf_len, || {
        let name = unsafe { cstr(name) }?;
        let options: RestoreOptions = serde_json::from_str(&unsafe { cstr(opts_json) }?)
            .map_err(|e| FfiError::invalid_argument(format!("invalid restore options: {e}")))?;
        let builder = builder(name, &options)?;
        Ok(Box::pin(async move {
            let sandbox = if let Some(progress) = options.creation_progress {
                super::creation_progress::restore(builder, progress).await?
            } else {
                builder.restore().await?
            };
            let backend_kind = sandbox.context_kind().as_str();
            let id = sandbox.id().to_string();
            let handle = register(sandbox)?;
            Ok(
                serde_json::json!({"handle":handle,"backend_kind":backend_kind,"id":id})
                    .to_string(),
            )
        }))
    })
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restore_pull_policy_reuses_existing_parser_before_dispatch() {
        for value in ["always", "if-missing", "if_missing", "never"] {
            let options: RestoreOptions = serde_json::from_value(
                serde_json::json!({"snapshot":"saved", "pull_policy":value}),
            )
            .unwrap();
            assert!(builder("child".into(), &options).is_ok());
        }
        let invalid: RestoreOptions = serde_json::from_value(
            serde_json::json!({"snapshot":"saved", "pull_policy":"invalid"}),
        )
        .unwrap();
        assert!(builder("child".into(), &invalid).is_err());
    }

    #[test]
    fn restore_guest_clock_preserves_explicit_policy_and_omission() {
        for (value, expected) in [
            (serde_json::Value::Null, None),
            (
                serde_json::json!("sync"),
                Some(microsandbox::sandbox::GuestClockPolicy::Sync),
            ),
            (
                serde_json::json!("off"),
                Some(microsandbox::sandbox::GuestClockPolicy::Off),
            ),
        ] {
            let options: RestoreOptions = serde_json::from_value(
                serde_json::json!({"snapshot":"saved", "guest_clock":value}),
            )
            .unwrap();
            assert_eq!(options.guest_clock, expected);
            assert!(builder("destination".into(), &options).is_ok());
        }
        assert!(
            serde_json::from_value::<RestoreOptions>(
                serde_json::json!({"snapshot":"saved", "guest_clock":"invalid"})
            )
            .is_err()
        );
    }

    #[test]
    fn restore_proxy_rejects_unsupported_auth_before_dispatch() {
        for proxy in [
            serde_json::json!({"protocol":"socks4", "address":"127.0.0.1:1080", "username":"user"}),
            serde_json::json!({"protocol":"socks5", "address":"127.0.0.1:1080", "password_source":{"kind":"literal"}}),
            serde_json::json!({"protocol":"invalid", "address":"127.0.0.1:1080"}),
        ] {
            let options: RestoreOptions =
                serde_json::from_value(serde_json::json!({"snapshot":"saved", "proxy":proxy}))
                    .unwrap();
            assert!(builder("child".into(), &options).is_err());
        }
        for protocol in ["socks4", "socks5", "http_connect"] {
            let options: RestoreOptions = serde_json::from_value(serde_json::json!({"snapshot":"saved", "proxy":{"protocol":protocol, "address":"127.0.0.1:1080"}})).unwrap();
            assert!(builder("child".into(), &options).is_ok());
        }
    }

    #[test]
    fn restore_rejects_fresh_boot_options() {
        for field in [
            "image",
            "network",
            "foreground_command",
            "replace",
            "detached",
            "background_command",
        ] {
            let mut value = serde_json::json!({"snapshot":"saved"});
            value[field] = serde_json::Value::Null;
            assert!(
                serde_json::from_value::<RestoreOptions>(value).is_err(),
                "{field}"
            );
        }
    }

    #[test]
    fn restore_command_defaults_keep_empty_argv_and_reject_invalid_shapes() {
        let options: RestoreOptions = serde_json::from_value(serde_json::json!({
            "snapshot":"saved", "workdir":"/root", "shell":"/bin/ash",
            "entrypoint":[], "cmd":[], "env":{"KEY":"", "OTHER":"literal"}
        }))
        .unwrap();
        assert_eq!(options.entrypoint, Some(vec![]));
        assert_eq!(options.cmd, Some(vec![]));
        assert!(builder("child".into(), &options).is_ok());
        for field in ["workdir", "shell", "entrypoint", "cmd", "env"] {
            let mut value = serde_json::json!({"snapshot":"saved"});
            value[field] = serde_json::json!(42);
            assert!(
                serde_json::from_value::<RestoreOptions>(value).is_err(),
                "{field}"
            );
        }
    }

    #[test]
    fn restore_parses_explicit_destination_controls() {
        let options: RestoreOptions = serde_json::from_value(serde_json::json!({
            "snapshot": "baseline", "cpus": 2, "memory_mib": 512,
            "network_policy": {"default_egress": "deny", "default_ingress": "deny", "rules": []},
            "max_connections": 0, "disable_network": true, "security_profile": "default",
            "max_duration_secs": 0, "idle_timeout_secs": 0
        }))
        .unwrap();
        assert_eq!(options.cpus, Some(2));
        assert_eq!(options.memory_mib, Some(512));
        assert_eq!(options.max_tcp_connections, Some(0));
        assert_eq!(options.max_duration_secs, Some(0));
        assert_eq!(options.idle_timeout_secs, Some(0));
        assert!(builder("destination".into(), &options).is_ok());
    }

    #[test]
    fn restore_ceilings_preserve_omission_and_reject_unrepresentable_values() {
        let omitted: RestoreOptions =
            serde_json::from_value(serde_json::json!({"snapshot": "saved"})).unwrap();
        assert!(omitted.max_cpus.is_none() && omitted.max_memory_mib.is_none());
        for (field, invalid) in [("max_cpus", 256_u64), ("max_memory_mib", 1_u64 << 32)] {
            for value in [
                serde_json::json!(-1),
                serde_json::json!(1.5),
                serde_json::json!(invalid),
            ] {
                let mut raw = serde_json::json!({"snapshot": "saved"});
                raw[field] = value;
                assert!(serde_json::from_value::<RestoreOptions>(raw).is_err());
            }
        }
        for (cpus, memory) in [(0, 0), (2, 512)] {
            let options: RestoreOptions = serde_json::from_value(serde_json::json!({
                "snapshot": "saved", "max_cpus": cpus, "max_memory_mib": memory,
            }))
            .unwrap();
            // Zero stays explicit so ordinary SDK resource admission can reject it.
            assert_eq!(options.max_cpus, Some(cpus));
            assert_eq!(options.max_memory_mib, Some(memory));
            assert!(builder("child".into(), &options).is_ok());
        }
    }

    #[test]
    fn restore_parses_control_mode_without_permitting_invalid_combinations() {
        for value in [
            serde_json::json!({"snapshot":"saved", "mode":"direct"}),
            serde_json::json!({"snapshot":"saved", "mode":"supervised", "supervisor_start_policy":"require_running"}),
        ] {
            let options: RestoreOptions = serde_json::from_value(value).unwrap();
            assert!(builder("destination".into(), &options).is_ok());
        }

        for value in [
            serde_json::json!({"snapshot":"saved", "mode":"direct", "supervisor_start_policy":"autostart"}),
            serde_json::json!({"snapshot":"saved", "mode":"unknown"}),
            serde_json::json!({"snapshot":"saved", "mode":"supervised", "supervisor_start_policy":"unknown"}),
        ] {
            let options: RestoreOptions = serde_json::from_value(value).unwrap();
            assert!(builder("destination".into(), &options).is_err());
        }
    }

    #[test]
    fn restore_connection_limits_preserve_omission_and_aliases() {
        let omitted: RestoreOptions =
            serde_json::from_value(serde_json::json!({"snapshot": "saved"})).unwrap();
        assert_eq!(omitted.max_tcp_connections, None);
        assert_eq!(omitted.max_udp_connections, None);

        for name in ["max_connections", "max_tcp_connections"] {
            for udp in [0, 7] {
                let options: RestoreOptions = serde_json::from_value(serde_json::json!({
                    "snapshot": "saved", name: 0, "max_udp_connections": udp
                }))
                .unwrap();
                assert_eq!(options.max_tcp_connections, Some(0));
                assert_eq!(options.max_udp_connections, Some(udp));
                assert!(builder("destination".into(), &options).is_ok());
            }
        }

        // Duplicate names must fail even when their values match, as they do
        // at the create boundary; neither spelling silently wins.
        for canonical in [0, 64] {
            let value = serde_json::json!({
                "snapshot": "saved", "max_connections": 0, "max_tcp_connections": canonical
            });
            assert!(serde_json::from_value::<RestoreOptions>(value).is_err());
        }
    }

    #[test]
    fn restore_dns_rebind_protection_is_optional_and_reaches_the_builder() {
        let omitted: RestoreOptions =
            serde_json::from_value(serde_json::json!({"snapshot": "saved"})).unwrap();
        assert_eq!(omitted.dns_rebind_protection, None);

        let options: RestoreOptions = serde_json::from_value(serde_json::json!({
            "snapshot": "saved",
            "dns_rebind_protection": false,
        }))
        .unwrap();
        assert_eq!(options.dns_rebind_protection, Some(false));
        assert!(builder("destination".into(), &options).is_ok());
    }

    #[test]
    fn restore_accept_queue_size_is_optional_and_reaches_the_builder() {
        let omitted: RestoreOptions =
            serde_json::from_value(serde_json::json!({"snapshot": "saved"})).unwrap();
        assert_eq!(omitted.tcp_accept_queue_size, None);

        let options: RestoreOptions = serde_json::from_value(serde_json::json!({
            "snapshot": "saved",
            "ports": [{"host_port": 8080, "guest_port": 80, "protocol": "tcp", "bind": "127.0.0.1"}],
            "tcp_accept_queue_size": 4096,
        }))
        .unwrap();
        assert_eq!(options.tcp_accept_queue_size, Some(4096));
        assert!(builder("destination".into(), &options).is_ok());
    }

    #[test]
    fn restore_rejects_nested_boot_network_options() {
        for field in [
            "tls",
            "dns",
            "ports",
            "ipv4_pool",
            "secrets",
            "max_connections",
            "max_tcp_connections",
            "max_udp_connections",
        ] {
            let mut policy = serde_json::json!({"default_egress":"deny", "rules":[]});
            policy[field] = serde_json::json!({});
            let value = serde_json::json!({"snapshot":"baseline", "network_policy":policy});
            assert!(
                serde_json::from_value::<RestoreOptions>(value).is_err(),
                "{field}"
            );
        }
    }

    #[test]
    fn create_rejects_discarded_restore_fields() {
        for field in ["snapshot", "snapshot_base", "snapshot_disk_only", "forked"] {
            let mut value = serde_json::json!({"image":"alpine"});
            value[field] = serde_json::Value::Null;
            assert!(
                serde_json::from_value::<super::super::SandboxCreateOpts>(value).is_err(),
                "{field}"
            );
        }
    }

    #[test]
    fn restore_proxy_supports_store_credentials_for_socks5_and_http_connect() {
        for protocol in ["socks5", "http_connect"] {
            let options: RestoreOptions = serde_json::from_value(serde_json::json!({
                "snapshot": "saved",
                "proxy": {
                    "protocol": protocol,
                    "address": "127.0.0.1:1080",
                    "username": "proxy-user",
                    "password_source": {"kind": "store", "reference": "proxy/restore"}
                }
            }))
            .unwrap();
            assert!(
                builder("destination".into(), &options).is_ok(),
                "{protocol}"
            );
        }

        let socks4_with_creds: RestoreOptions = serde_json::from_value(serde_json::json!({
            "snapshot": "saved",
            "proxy": {
                "protocol": "socks4",
                "address": "127.0.0.1:1080",
                "username": "proxy-user",
                "password_source": {"kind": "store", "reference": "proxy/restore"}
            }
        }))
        .unwrap();
        assert!(builder("destination".into(), &socks4_with_creds).is_err());
    }
}
