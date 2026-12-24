//! Portable JSON translation into [`NetworkConfig`] for cross-platform runtimes.
//!
//! Used by both [`build_portable_sandbox_config`](super::spec::build_portable_sandbox_config)
//! and `sdk/uniffi`'s in-process `SmoltcpNetwork` host so desktop, mobile, and browser
//! builders share one validation and parsing implementation.

use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use ipnetwork::{Ipv4Network, Ipv6Network};
use microsandbox_network::builder::{
    DnsBuilder, HttpBuilder, NetworkBuilder, NetworkRateLimiterBuilder, RateLimiterBuilder,
    SecretBuilder, TlsBuilder,
};
use microsandbox_network::config::{NetworkConfig, PortProtocol, PublishedPort};
use microsandbox_network::dns::Nameserver;
use microsandbox_network::secrets::config::SecretEntry;
use microsandbox_network::{OutboundProxy, OutboundProxyBuilder, OutboundProxyConfig as _};
use microsandbox_types::{HttpDenyResponseFormat, SecretSource, SecretViolationAction};
use microsandbox_utils::size::Bytes;
use serde::Deserialize;
use serde_json::Value;

use super::policy::parse_portable_network_policy;
use super::spec::collection;
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PortableSecretSubstitution {
    headers: Option<bool>,
    #[serde(default, alias = "header_fields")]
    header_fields: Vec<String>,
    query: Option<bool>,
    body: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PortableSecretEntry {
    #[serde(alias = "env_var")]
    env_var: String,
    #[serde(default)]
    value: String,
    placeholder: Option<String>,
    #[serde(default, alias = "allowed_hosts")]
    allowed_hosts: Vec<String>,
    #[serde(default, alias = "allowed_host_patterns")]
    allowed_host_patterns: Vec<String>,
    #[serde(default, alias = "allow_any_host")]
    allow_any_host: bool,
    #[serde(
        default,
        alias = "passthrough_hosts",
        alias = "allowPlaceholderFor",
        alias = "allow_placeholder_for"
    )]
    passthrough_hosts: Vec<String>,
    #[serde(alias = "violation_action")]
    violation_action: Option<String>,
    #[serde(alias = "require_tls_identity")]
    require_tls_identity: Option<bool>,
    substitution: Option<PortableSecretSubstitution>,
    substitute_in_headers: Option<bool>,
    substitute_in_query: Option<bool>,
    substitute_in_body: Option<bool>,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Parse and validate a portable JSON `network` object into a [`NetworkConfig`].
///
/// Accepts both the standalone `network` object and a full sandbox config containing a
/// `network` field. Returns a disabled [`NetworkConfig`] when `enabled` is `false`.
pub fn parse_portable_network_config(value: &Value) -> MicrosandboxResult<NetworkConfig> {
    let net = value
        .get("network")
        .filter(|inner| inner.is_object())
        .unwrap_or(value);

    let Some(obj) = net.as_object() else {
        return Err(MicrosandboxError::InvalidConfig(
            "network configuration must be a JSON object".to_owned(),
        ));
    };

    let enabled = obj.get("enabled").and_then(Value::as_bool).unwrap_or(true);
    if !enabled {
        return NetworkBuilder::new()
            .enabled(false)
            .build()
            .map_err(MicrosandboxError::from);
    }

    let mut builder = NetworkBuilder::new().enabled(true);

    if let Some(strict) = obj.get("strict").and_then(Value::as_bool) {
        builder = builder.strict(strict);
    }

    if let Some(trust_host_cas) = obj
        .get("trustHostCAs")
        .or_else(|| obj.get("trust_host_cas"))
        .and_then(Value::as_bool)
    {
        builder = builder.trust_host_cas(trust_host_cas);
    }

    if let Some(max_tcp) = obj.get("maxTcpConnections").and_then(Value::as_u64) {
        builder = builder.max_tcp_connections(max_tcp as usize);
    }

    if let Some(max_udp) = obj.get("maxUdpConnections").and_then(Value::as_u64) {
        builder = builder.max_udp_connections(max_udp as usize);
    }

    if let Some(max_inbound) = obj
        .get("maxInboundTcpConnections")
        .or_else(|| obj.get("max_inbound_tcp_connections"))
        .and_then(Value::as_u64)
    {
        builder = builder.max_inbound_tcp_connections(max_inbound as usize);
    }

    if let Some(queue_size) = obj
        .get("tcpAcceptQueueSize")
        .or_else(|| obj.get("tcp_accept_queue_size"))
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
    {
        builder = builder.tcp_accept_queue_size(queue_size);
    }

    if let Some(pool_str) = obj
        .get("ipv4Pool")
        .or_else(|| obj.get("ipv4_pool"))
        .and_then(Value::as_str)
    {
        let pool: Ipv4Network = pool_str.parse().map_err(|err| {
            MicrosandboxError::InvalidConfig(format!("invalid ipv4Pool `{pool_str}`: {err}"))
        })?;
        builder = builder.ipv4_pool(pool);
    }

    if let Some(pool_str) = obj
        .get("ipv6Pool")
        .or_else(|| obj.get("ipv6_pool"))
        .and_then(Value::as_str)
    {
        let pool: Ipv6Network = pool_str.parse().map_err(|err| {
            MicrosandboxError::InvalidConfig(format!("invalid ipv6Pool `{pool_str}`: {err}"))
        })?;
        builder = builder.ipv6_pool(pool);
    }

    if let Some(prefix_str) = obj
        .get("nat64Prefix")
        .or_else(|| obj.get("nat64_prefix"))
        .and_then(Value::as_str)
    {
        let prefix: Ipv6Network = prefix_str.parse().map_err(|err| {
            MicrosandboxError::InvalidConfig(format!("invalid nat64Prefix `{prefix_str}`: {err}"))
        })?;
        builder = builder.nat64_prefix(prefix);
    }

    if let Some(raw_rl) = obj
        .get("rateLimiter")
        .or_else(|| obj.get("rate_limiter"))
        .filter(|v| v.is_object())
    {
        let rl_val = raw_rl.clone();
        builder = builder.rate_limiter(move |rl| apply_rate_limiter(rl, &rl_val));
    }

    if let Some(raw_policy) = obj.get("policy").filter(|v| !v.is_null()) {
        let policy = parse_portable_network_policy(raw_policy)?;
        builder = builder.policy(policy);
    }

    builder = builder.ports(collection(net, "ports", parse_port)?);

    if let Some(dns) = obj.get("dns").filter(|v| !v.is_null()) {
        if !dns.is_object() {
            return Err(MicrosandboxError::InvalidConfig(
                "dns must be an object".into(),
            ));
        }
        let servers = collection(dns, "nameservers", |value| {
            value
                .as_str()
                .and_then(|s| s.parse::<Nameserver>().ok())
                .ok_or_else(|| MicrosandboxError::InvalidConfig("invalid DNS nameserver".into()))
        })?;
        builder = builder.dns(|db| apply_dns(db, dns, servers));
    }

    if let Some(raw_tls) = obj.get("tls").filter(|v| v.is_object()) {
        let tls_val = raw_tls.clone();
        builder = builder.tls(move |tb| apply_tls(tb, &tls_val));
    }

    if let Some(raw_http) = obj.get("http").filter(|v| v.is_object()) {
        let http_val = raw_http.clone();
        builder = builder.http(move |hb| apply_http(hb, &http_val));
    }

    if let Some(action_str) = obj.get("secretViolationAction").and_then(Value::as_str) {
        let action = parse_violation_action(action_str)?;
        builder = builder.secret_violation_action(action);
    }

    if let Some(hosts) = obj
        .get("secretPassthroughHosts")
        .or_else(|| obj.get("secret_passthrough_hosts"))
        .and_then(Value::as_array)
    {
        let mut parsed_hosts = Vec::with_capacity(hosts.len());
        for host in hosts {
            let s = host.as_str().ok_or_else(|| {
                MicrosandboxError::InvalidConfig(
                    "secretPassthroughHosts entries must be strings".to_owned(),
                )
            })?;
            parsed_hosts.push(s.to_owned());
        }
        if !parsed_hosts.is_empty() {
            builder = builder.secrets(move |mut sb| {
                for host in parsed_hosts {
                    sb = sb.allow_placeholders_for(host);
                }
                sb
            });
        }
    }

    builder = builder.secret_entries(collection(net, "secrets", parse_secret)?);

    if let Some(raw_proxy) = obj
        .get("proxy")
        .or_else(|| obj.get("outboundProxy"))
        .or_else(|| obj.get("outbound_proxy"))
        .filter(|v| !v.is_null())
    {
        let proxy = parse_portable_outbound_proxy(raw_proxy)?;
        builder = builder.outbound_proxy(proxy);
    }

    builder.build().map_err(MicrosandboxError::from)
}

/// Parse and validate a portable JSON outbound proxy specification (`httpConnect`,
/// `socks4`, or `socks5`) into an [`OutboundProxy`].
pub fn parse_portable_outbound_proxy(raw: &Value) -> MicrosandboxResult<OutboundProxy> {
    let kind = raw
        .get("kind")
        .or_else(|| raw.get("protocol"))
        .and_then(Value::as_str)
        .ok_or_else(|| {
            MicrosandboxError::InvalidConfig("outbound proxy missing `kind`/`protocol`".to_owned())
        })?;

    let address = raw.get("address").and_then(Value::as_str).ok_or_else(|| {
        MicrosandboxError::InvalidConfig("outbound proxy missing `address`".to_owned())
    })?;

    let username = raw.get("username").and_then(Value::as_str);
    let password_env = raw
        .get("passwordEnvVar")
        .or_else(|| raw.get("password_env_var"))
        .and_then(Value::as_str);

    let builder = OutboundProxyBuilder::new();

    let result = match kind {
        "httpConnect" | "http_connect" => {
            let mut b = builder.http_connect(address);
            if let (Some(user), Some(env_var)) = (username, password_env) {
                b = b.credentials(
                    user,
                    SecretSource::Env {
                        var: env_var.to_owned(),
                    },
                );
            }
            b.build()
        }
        "socks4" => {
            let mut b = builder.socks4(address);
            if let Some(uid) = raw
                .get("userId")
                .or_else(|| raw.get("user_id"))
                .and_then(Value::as_str)
            {
                b = b.user_id(uid);
            }
            b.build()
        }
        "socks5" => {
            let mut b = builder.socks5(address);
            if let (Some(user), Some(env_var)) = (username, password_env) {
                b = b.credentials(
                    user,
                    SecretSource::Env {
                        var: env_var.to_owned(),
                    },
                );
            }
            b.build()
        }
        other => {
            return Err(MicrosandboxError::InvalidConfig(format!(
                "unsupported outbound proxy kind `{other}`"
            )));
        }
    };

    result.map_err(|err| MicrosandboxError::InvalidConfig(err.to_string()))
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

fn parse_port(item: &Value) -> MicrosandboxResult<PublishedPort> {
    let host = item
        .get("host")
        .or_else(|| item.get("hostPort"))
        .and_then(Value::as_u64)
        .and_then(|v| u16::try_from(v).ok())
        .ok_or_else(|| MicrosandboxError::InvalidConfig("invalid host port".to_owned()))?;

    let guest = item
        .get("guest")
        .or_else(|| item.get("guestPort"))
        .and_then(Value::as_u64)
        .and_then(|v| u16::try_from(v).ok())
        .ok_or_else(|| MicrosandboxError::InvalidConfig("invalid guest port".to_owned()))?;

    let protocol = match item.get("protocol") {
        None => PortProtocol::Tcp,
        Some(Value::String(s)) if s.eq_ignore_ascii_case("udp") => PortProtocol::Udp,
        Some(Value::String(s)) if s.eq_ignore_ascii_case("tcp") => PortProtocol::Tcp,
        _ => {
            return Err(MicrosandboxError::InvalidConfig(
                "protocol must be tcp or udp".into(),
            ));
        }
    };

    let bind = match item
        .get("hostBind")
        .or_else(|| item.get("bind"))
        .and_then(Value::as_str)
    {
        Some(raw_ip) => Some(raw_ip.parse::<IpAddr>().map_err(|e| {
            MicrosandboxError::InvalidConfig(format!("invalid port hostBind `{raw_ip}`: {e}"))
        })?),
        None => None,
    };

    Ok(PublishedPort {
        host_port: host,
        guest_port: guest,
        protocol,
        host_bind: bind.unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
    })
}

fn apply_dns(mut builder: DnsBuilder, dns: &Value, servers: Vec<Nameserver>) -> DnsBuilder {
    if let Some(rebind) = dns.get("rebindProtection").and_then(Value::as_bool) {
        builder = builder.rebind_protection(rebind);
    }

    if !servers.is_empty() {
        builder = builder.nameservers(servers);
    }

    if let Some(timeout_ms) = dns.get("queryTimeoutMs").and_then(Value::as_u64) {
        builder = builder.query_timeout_ms(timeout_ms);
    }

    builder
}

fn apply_tls(mut builder: TlsBuilder, tls: &Value) -> TlsBuilder {
    if let Some(enabled) = tls.get("enabled").and_then(Value::as_bool) {
        builder = builder.enabled(enabled);
    }

    if let Some(bypass) = tls.get("bypass").and_then(Value::as_array) {
        for pattern in bypass.iter().filter_map(Value::as_str) {
            builder = builder.bypass(pattern);
        }
    }

    if let Some(verify) = tls.get("verifyUpstream").and_then(Value::as_bool) {
        builder = builder.verify_upstream(verify);
    }

    if let Some(ports) = tls.get("interceptedPorts").and_then(Value::as_array) {
        let parsed: Vec<u16> = ports
            .iter()
            .filter_map(Value::as_u64)
            .filter_map(|v| u16::try_from(v).ok())
            .collect();
        if !parsed.is_empty() {
            builder = builder.intercepted_ports(parsed);
        }
    }

    if let Some(block_quic) = tls
        .get("blockQuic")
        .or_else(|| tls.get("blockQuicOnIntercept"))
        .or_else(|| tls.get("block_quic_on_intercept"))
        .and_then(Value::as_bool)
    {
        builder = builder.block_quic(block_quic);
    }

    if let Some(paths) = tls.get("upstreamCaCertPaths").and_then(Value::as_array) {
        for path in paths.iter().filter_map(Value::as_str) {
            builder = builder.upstream_ca_cert(PathBuf::from(path));
        }
    }

    builder
}

fn apply_http(mut builder: HttpBuilder, http: &Value) -> HttpBuilder {
    if let Some(enabled) = http
        .get("denyResponse")
        .or_else(|| http.get("deny_response"))
        .and_then(Value::as_bool)
    {
        builder = builder.deny_response(enabled);
    }

    if let Some(fmt) = http
        .get("denyResponseFormat")
        .or_else(|| http.get("deny_response_format"))
        .and_then(Value::as_str)
    {
        match fmt.to_ascii_lowercase().as_str() {
            "json" => builder = builder.deny_response_format(HttpDenyResponseFormat::Json),
            "text" => builder = builder.deny_response_format(HttpDenyResponseFormat::Text),
            _ => {}
        }
    }

    if let Some(msg) = http
        .get("denyMessage")
        .or_else(|| http.get("deny_message"))
        .and_then(Value::as_str)
    {
        builder = builder.deny_message(msg);
    }

    if let Some(msg) = http
        .get("networkDenyMessage")
        .or_else(|| http.get("network_deny_message"))
        .and_then(Value::as_str)
    {
        builder = builder.network_deny_message(msg);
    }

    if let Some(msg) = http
        .get("secretDenyMessage")
        .or_else(|| http.get("secret_deny_message"))
        .and_then(Value::as_str)
    {
        builder = builder.secret_deny_message(msg);
    }

    builder
}

fn parse_secret(sec: &Value) -> MicrosandboxResult<SecretEntry> {
    let parsed: PortableSecretEntry = serde_json::from_value(sec.clone()).map_err(|err| {
        MicrosandboxError::InvalidConfig(format!("invalid portable secret entry: {err}"))
    })?;

    if parsed.env_var.trim().is_empty() {
        return Err(MicrosandboxError::InvalidConfig(
            "secret envVar must be non-empty".into(),
        ));
    }

    let violation_action = parsed
        .violation_action
        .as_deref()
        .map(parse_violation_action)
        .transpose()?;

    let mut all_allowed_hosts =
        Vec::with_capacity(parsed.allowed_hosts.len() + parsed.allowed_host_patterns.len());
    all_allowed_hosts.extend(parsed.allowed_hosts);
    all_allowed_hosts.extend(parsed.allowed_host_patterns);

    let mut sb = SecretBuilder::new()
        .env(parsed.env_var)
        .value(parsed.value)
        .allow_hosts(all_allowed_hosts)
        .allow_any_host_dangerous(parsed.allow_any_host)
        .allow_placeholders_for(parsed.passthrough_hosts);

    if let Some(ph) = parsed.placeholder {
        sb = sb.placeholder(ph);
    }

    if let Some(action) = violation_action {
        sb = sb.violation_action(action);
    }

    if let Some(enabled) = parsed.require_tls_identity {
        sb = sb.require_tls_identity(enabled);
    }

    if let Some(sub) = parsed.substitution {
        if let Some(enabled) = sub.headers {
            if enabled && !sub.header_fields.is_empty() {
                sb = sb.substitute_in_header_fields(sub.header_fields);
            } else {
                sb = sb.substitute_in_headers(enabled);
            }
        } else if !sub.header_fields.is_empty() {
            sb = sb.substitute_in_header_fields(sub.header_fields);
        }

        if let Some(enabled) = sub.query {
            sb = sb.substitute_in_query(enabled);
        }

        if let Some(enabled) = sub.body {
            sb = sb.substitute_in_body(enabled);
        }
    } else {
        if let Some(enabled) = parsed.substitute_in_headers {
            sb = sb.substitute_in_headers(enabled);
        }
        if let Some(enabled) = parsed.substitute_in_query {
            sb = sb.substitute_in_query(enabled);
        }
        if let Some(enabled) = parsed.substitute_in_body {
            sb = sb.substitute_in_body(enabled);
        }
    }

    sb.build().map_err(MicrosandboxError::from)
}

fn apply_rate_limiter(mut rl: NetworkRateLimiterBuilder, raw: &Value) -> NetworkRateLimiterBuilder {
    if let Some(egress) = raw.get("egress").filter(|v| v.is_object()) {
        let val = egress.clone();
        rl = rl.egress(move |b| apply_rate_bucket(b, &val));
    }

    if let Some(ingress) = raw.get("ingress").filter(|v| v.is_object()) {
        let val = ingress.clone();
        rl = rl.ingress(move |b| apply_rate_bucket(b, &val));
    }

    rl
}

fn apply_rate_bucket(mut b: RateLimiterBuilder, raw: &Value) -> RateLimiterBuilder {
    let bw_bytes = raw
        .get("bandwidthBytes")
        .or_else(|| raw.get("bandwidth_bytes"))
        .and_then(Value::as_u64);
    let bw_refill = raw
        .get("bandwidthRefillMs")
        .or_else(|| raw.get("bandwidth_refill_ms"))
        .and_then(Value::as_u64);
    if let (Some(bytes), Some(ms)) = (bw_bytes, bw_refill) {
        b = b.bandwidth(Bytes::from(bytes), Duration::from_millis(ms));
        if let Some(burst) = raw
            .get("bandwidthBurstBytes")
            .or_else(|| raw.get("bandwidth_burst_bytes"))
            .and_then(Value::as_u64)
        {
            b = b.bandwidth_burst(Bytes::from(burst));
        }
    }

    let ops_count = raw
        .get("opsCount")
        .or_else(|| raw.get("ops_count"))
        .and_then(Value::as_u64);
    let ops_refill = raw
        .get("opsRefillMs")
        .or_else(|| raw.get("ops_refill_ms"))
        .and_then(Value::as_u64);
    if let (Some(count), Some(ms)) = (ops_count, ops_refill) {
        b = b.ops(count, Duration::from_millis(ms));
        if let Some(burst) = raw
            .get("opsBurst")
            .or_else(|| raw.get("ops_burst"))
            .and_then(Value::as_u64)
        {
            b = b.ops_burst(burst);
        }
    }

    b
}

fn parse_violation_action(raw: &str) -> MicrosandboxResult<SecretViolationAction> {
    match raw {
        "block" => Ok(SecretViolationAction::Block),
        "block-and-log" | "block_and_log" | "blockAndLog" => Ok(SecretViolationAction::BlockAndLog),
        "block-and-terminate" | "block_and_terminate" | "blockAndTerminate" => {
            Ok(SecretViolationAction::BlockAndTerminate)
        }
        other => Err(MicrosandboxError::InvalidConfig(format!(
            "invalid secret violation action `{other}`"
        ))),
    }
}
