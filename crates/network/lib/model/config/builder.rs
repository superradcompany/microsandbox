//! Fluent builder API for [`NetworkConfig`].
//!
//! Used by `SandboxBuilder::network(|n| n.port(8080, 80).policy(...))`.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use ipnetwork::{Ipv4Network, Ipv6Network};
use microsandbox_types::{
    HttpDenyResponseFormat, NetworkRateLimitDirection, NetworkRateLimiterConfig, RateLimiterConfig,
    ScopedUpstreamCaCert, ScopedVerifyUpstream, TlsConfig, TokenBucketConfig,
};
use microsandbox_utils::size::Bytes;
use zeroize::Zeroizing;

use crate::config::{
    ConnectionLimit, DnsConfig, HttpConfig, InterfaceOverrides, NetworkConfig, PortProtocol,
    PublishedPort, TcpAcceptQueueSize, TcpConfig, UdpConfig,
};
use crate::dns::Nameserver;
use crate::policy::{BuildError, NetworkPolicy};
use crate::secrets::config::{
    HostPattern, SecretEntry, SecretSource, SecretSubstitution, SecretViolationAction,
};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const DNS_POLICY_FIELDS: [&str; 3] = [
    "dns.rebind_protection",
    "dns.nameservers",
    "dns.query_timeout_ms",
];
const TLS_POLICY_FIELDS: [&str; 10] = [
    "tls.enabled",
    "tls.intercepted_ports",
    "tls.bypass",
    "tls.verify_upstream",
    "tls.block_quic_on_intercept",
    "tls.upstream_ca_cert",
    "tls.scoped_upstream_ca_cert",
    "tls.scoped_verify_upstream",
    "tls.intercept_ca.cert_path",
    "tls.intercept_ca.key_path",
];

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Fluent builder for [`NetworkConfig`].
#[derive(Clone)]
pub struct NetworkBuilder {
    config: NetworkConfig,
    errors: Vec<BuildError>,
    http_override: bool,
    secret_policy_override: bool,
    policy_fields: BTreeSet<&'static str>,
}

/// Fluent builder for HTTP denial responses.
#[derive(Default)]
pub struct HttpBuilder {
    config: HttpConfig,
    explicit: bool,
}

/// Fluent builder for [`TcpConfig`].
#[derive(Default)]
pub struct TcpBuilder {
    config: TcpConfig,
    errors: Vec<BuildError>,
}

/// Fluent builder for [`UdpConfig`].
#[derive(Default)]
pub struct UdpBuilder {
    config: UdpConfig,
}

/// Fluent builder for [`DnsConfig`].
pub struct DnsBuilder {
    config: DnsConfig,
    policy_fields: BTreeSet<&'static str>,
}

/// Fluent builder for [`TlsConfig`].
pub struct TlsBuilder {
    config: TlsConfig,
    policy_fields: BTreeSet<&'static str>,
}

/// Fluent builder for a single [`SecretEntry`].
///
/// ```ignore
/// SecretBuilder::new()
///     .env("OPENAI_API_KEY")
///     .value(api_key)
///     .allow("api.openai.com")
///     .build()?
/// ```
pub struct SecretBuilder {
    error: Option<BuildError>,
    env_var: Option<String>,
    value: Option<String>,
    source: Option<SecretSource>,
    placeholder: Option<String>,
    allowed_hosts: Vec<HostPattern>,
    substitution: SecretSubstitution,
    passthrough_hosts: Vec<HostPattern>,
    violation_action: Option<SecretViolationAction>,
    require_tls_identity: bool,
}

/// Fluent builder for sandbox-wide secret defaults.
#[derive(Default)]
pub struct SecretsBuilder {
    passthrough_hosts: Vec<HostPattern>,
    violation_action: Option<SecretViolationAction>,
}

/// Fluent builder for both directions of a [`NetworkRateLimiterConfig`].
///
/// ```ignore
/// .rate_limiter(|r| r
///     .egress(|r| r.bandwidth(1.mib(), Duration::from_secs(1)))
///     .ingress(|r| r.ops(1_000, Duration::from_secs(1)))
/// )
/// ```
#[derive(Default)]
pub struct NetworkRateLimiterBuilder {
    config: NetworkRateLimiterConfig,
    errors: Vec<BuildError>,
}

/// Fluent builder for one direction's [`RateLimiterConfig`].
///
/// ```ignore
/// .egress(|r| r
///     .bandwidth(1.mib(), Duration::from_secs(1))
///     .bandwidth_burst(512.kib())
///     .ops(1_000, Duration::from_secs(1))
///     .ops_burst(500)
/// )
/// ```
pub struct RateLimiterBuilder {
    direction: NetworkRateLimitDirection,
    bandwidth: Option<TokenBucketConfig>,
    ops: Option<TokenBucketConfig>,
    bandwidth_burst: Option<u64>,
    ops_burst: Option<u64>,
    /// First bucket whose refill interval cannot be represented on the wire.
    refill_error: Option<(&'static str, RefillTimeError)>,
}

#[derive(Clone, Copy, Debug)]
enum RefillTimeError {
    TooShort,
    Precision,
    TooLong,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl HttpBuilder {
    /// Create HTTP settings with JSON denial responses enabled.
    pub fn new() -> Self {
        Self::default()
    }

    /// Enable readable HTTP denial responses. Enabled by default locally.
    pub fn deny_response(mut self, enabled: bool) -> Self {
        self.explicit = true;
        self.config.deny_response = enabled;
        self
    }

    /// Choose the response format. Defaults to JSON.
    pub fn deny_response_format(mut self, format: HttpDenyResponseFormat) -> Self {
        self.explicit = true;
        self.config.deny_response_format = format;
        self
    }

    /// Set the legacy text message, substituting `{host}`. Ignored in JSON mode.
    /// Deprecated: prefer JSON mode and `network_deny_message` for new integrations.
    pub fn deny_message(mut self, message: impl Into<String>) -> Self {
        self.explicit = true;
        self.config.deny_message = Some(message.into());
        self
    }

    /// Set the network-denial JSON `message`. Used as-is.
    /// Requires `deny_response(true)` and JSON mode. An empty message preserves the code with an empty `message`;
    /// omission uses the default.
    pub fn network_deny_message(mut self, message: impl Into<String>) -> Self {
        self.explicit = true;
        self.config.network_deny_message = Some(message.into());
        self
    }

    /// Set the literal secret-denial JSON message. Requires `deny_response(true)` and JSON mode.
    /// Omission uses the default; an empty string leaves `message` empty.
    pub fn secret_deny_message(mut self, message: impl Into<String>) -> Self {
        self.explicit = true;
        self.config.secret_deny_message = Some(message.into());
        self
    }

    /// Return the HTTP configuration.
    pub fn build(self) -> HttpConfig {
        self.config
    }
}

impl TcpBuilder {
    /// Create TCP settings with defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the TCP connection cap; zero explicitly selects unlimited.
    pub fn max_connections(mut self, max: usize) -> Self {
        self.config.max_connections = Some(ConnectionLimit::from(max));
        self
    }

    /// Set the active inbound TCP cap across all published ports; zero selects unlimited.
    pub fn max_inbound_connections(mut self, max: usize) -> Self {
        self.config.max_inbound_connections = Some(ConnectionLimit::from(max));
        self
    }

    /// Set the accept-queue depth for published TCP port listeners. Defaults to 1024.
    ///
    /// Valid values are `1..=i32::MAX`; anything else records
    /// [`BuildError::InvalidTcpAcceptQueueSize`].
    pub fn accept_queue_size(mut self, size: u32) -> Self {
        match TcpAcceptQueueSize::try_from(size) {
            Ok(size) => self.config.accept_queue_size = Some(size),
            Err(err) => self.errors.push(err.into()),
        }
        self
    }

    /// Enable or disable Nagle batching on guest-facing TCP relays.
    pub fn nagle(mut self, enabled: bool) -> Self {
        self.config.nagle = Some(enabled);
        self
    }

    /// Consume the builder and return the TCP configuration.
    pub fn build(mut self) -> Result<TcpConfig, BuildError> {
        if let Some(err) = self.errors.drain(..).next() {
            return Err(err);
        }
        Ok(self.config)
    }
}

impl UdpBuilder {
    /// Create UDP settings with defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the UDP relay session limit; zero explicitly selects unlimited.
    pub fn max_connections(mut self, max: usize) -> Self {
        self.config.max_connections = Some(ConnectionLimit::from(max));
        self
    }

    /// Return the UDP configuration.
    pub fn build(self) -> UdpConfig {
        self.config
    }
}

impl NetworkBuilder {
    /// Start building a network configuration with defaults.
    pub fn new() -> Self {
        Self {
            config: NetworkConfig::default(),
            errors: Vec::new(),
            http_override: false,
            secret_policy_override: true,
            policy_fields: DNS_POLICY_FIELDS
                .into_iter()
                .chain(TLS_POLICY_FIELDS)
                .collect(),
        }
    }

    /// Start building from an existing network configuration.
    pub fn from_config(config: NetworkConfig) -> Self {
        Self {
            config,
            errors: Vec::new(),
            http_override: true,
            secret_policy_override: true,
            policy_fields: DNS_POLICY_FIELDS
                .into_iter()
                .chain(TLS_POLICY_FIELDS)
                .collect(),
        }
    }

    /// Seed SDK layering without treating inherited HTTP defaults as a caller override.
    #[doc(hidden)]
    pub fn from_inherited_config(config: NetworkConfig) -> Self {
        Self {
            config,
            errors: Vec::new(),
            http_override: false,
            secret_policy_override: false,
            policy_fields: BTreeSet::new(),
        }
    }

    /// Whether this builder explicitly selected HTTP settings, including the default value.
    #[doc(hidden)]
    pub fn has_http_override(&self) -> bool {
        self.http_override
    }

    /// Whether the enclosing secret policy was explicitly selected, even unchanged.
    #[doc(hidden)]
    pub fn has_secret_policy_override(&self) -> bool {
        self.secret_policy_override
    }

    /// Policy fields selected explicitly by replacement or scalar setters.
    /// Inherited values and additions to inherited lists do not establish missing history.
    #[doc(hidden)]
    pub fn explicit_policy_fields(&self) -> &BTreeSet<&'static str> {
        &self.policy_fields
    }

    /// Enable or disable networking.
    pub fn enabled(mut self, enabled: bool) -> Self {
        self.config.enabled = enabled;
        self
    }

    /// Publish a TCP port: `host_port` on the host maps to `guest_port` in the guest.
    pub fn port(self, host_port: u16, guest_port: u16) -> Self {
        self.port_bind(
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            host_port,
            guest_port,
        )
    }

    /// Publish a UDP port.
    pub fn port_udp(self, host_port: u16, guest_port: u16) -> Self {
        self.port_udp_bind(
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            host_port,
            guest_port,
        )
    }

    /// Publish a TCP port on a specific host bind address.
    pub fn port_bind(self, host_bind: IpAddr, host_port: u16, guest_port: u16) -> Self {
        self.add_port(host_bind, host_port, guest_port, PortProtocol::Tcp)
    }

    /// Publish a UDP port on a specific host bind address.
    pub fn port_udp_bind(self, host_bind: IpAddr, host_port: u16, guest_port: u16) -> Self {
        self.add_port(host_bind, host_port, guest_port, PortProtocol::Udp)
    }

    fn add_port(
        mut self,
        host_bind: IpAddr,
        host_port: u16,
        guest_port: u16,
        protocol: PortProtocol,
    ) -> Self {
        self.config.ports.push(PublishedPort {
            host_port,
            guest_port,
            protocol,
            host_bind,
        });
        self
    }

    /// Set the network policy.
    pub fn policy(mut self, policy: NetworkPolicy) -> Self {
        self.config.policy = policy;
        self
    }

    /// Configure DNS interception via a closure.
    ///
    /// ```ignore
    /// .dns(|d| d
    ///     .nameservers(["1.1.1.1".parse::<Nameserver>()?])
    ///     .rebind_protection(false)
    /// )
    /// ```
    pub fn dns(mut self, f: impl FnOnce(DnsBuilder) -> DnsBuilder) -> Self {
        let builder = f(DnsBuilder::new());
        self.policy_fields
            .extend(builder.policy_fields.iter().copied());
        self.config.dns = builder.build();
        self
    }

    /// Configure DNS starting from the current values instead of defaults.
    #[doc(hidden)]
    pub fn dns_overlay(mut self, f: impl FnOnce(DnsBuilder) -> DnsBuilder) -> Self {
        let builder = f(DnsBuilder::from_config(self.config.dns));
        self.policy_fields
            .extend(builder.policy_fields.iter().copied());
        self.config.dns = builder.build();
        self
    }

    /// Configure TLS interception via a closure.
    pub fn tls(mut self, f: impl FnOnce(TlsBuilder) -> TlsBuilder) -> Self {
        let builder = f(TlsBuilder::new());
        self.policy_fields
            .extend(builder.policy_fields.iter().copied());
        self.config.tls = builder.build();
        self
    }

    /// Configure TLS interception starting from the current values instead of defaults.
    #[doc(hidden)]
    pub fn tls_overlay(mut self, f: impl FnOnce(TlsBuilder) -> TlsBuilder) -> Self {
        let builder = f(TlsBuilder::from_config(self.config.tls));
        self.policy_fields
            .extend(builder.policy_fields.iter().copied());
        self.config.tls = builder.build();
        self
    }

    /// Enable or disable strict hostname-policy enforcement.
    pub fn strict(mut self, enabled: bool) -> Self {
        self.config.strict = enabled;
        self
    }

    /// Add a secret via a closure builder.
    ///
    /// ```ignore
    /// .secret(|s| s
    ///     .env("OPENAI_API_KEY")
    ///     .value(api_key)
    ///     .allow("api.openai.com")
    /// )
    /// ```
    pub fn secret(mut self, f: impl FnOnce(SecretBuilder) -> SecretBuilder) -> Self {
        match f(SecretBuilder::new()).build_at(self.config.secrets.secrets.len()) {
            Ok(entry) => self.secret_entry(entry),
            Err(error) => {
                self.errors.push(error);
                self
            }
        }
    }

    /// Add a materialized secret entry.
    pub fn secret_entry(mut self, entry: SecretEntry) -> Self {
        self.config.secrets.secrets.push(entry);
        self
    }

    /// Configure sandbox-wide secret defaults.
    pub fn secrets(mut self, f: impl FnOnce(SecretsBuilder) -> SecretsBuilder) -> Self {
        let defaults = f(SecretsBuilder::default());
        if !defaults.passthrough_hosts.is_empty() {
            self.config
                .secrets
                .passthrough_hosts
                .get_or_insert_with(Vec::new)
                .extend(defaults.passthrough_hosts);
        }
        if let Some(action) = defaults.violation_action {
            self = self.secret_violation_action(action);
        }
        self
    }

    /// Shorthand: add a secret with env var, value, placeholder, and allowed host.
    pub fn secret_env(
        mut self,
        env_var: impl Into<String>,
        value: impl Into<String>,
        placeholder: impl Into<String>,
        allowed_host: impl Into<String>,
    ) -> Self {
        self.config.secrets.secrets.push(SecretEntry {
            env_var: env_var.into(),
            value: Zeroizing::new(value.into()),
            source: None,
            placeholder: placeholder.into(),
            allowed_hosts: vec![HostPattern::Exact(allowed_host.into())],
            substitution: SecretSubstitution::default(),
            passthrough_hosts: Vec::new(),
            violation_action: None,
            require_tls_identity: true,
        });
        self
    }

    /// Set the default action for blocked secret placeholders.
    pub fn secret_violation_action(mut self, action: SecretViolationAction) -> Self {
        self.config.secrets.violation_action = action;
        self.secret_policy_override = true;
        self
    }

    /// Deprecated alias for [`Self::tcp`] with [`TcpBuilder::max_connections`].
    #[deprecated(note = "use .tcp(|t| t.max_connections(...)) instead")]
    pub fn max_connections(self, max: usize) -> Self {
        self.tcp(|t| t.max_connections(max))
    }

    /// Set the TCP connection cap; zero explicitly selects unlimited.
    #[deprecated(note = "use .tcp(|t| t.max_connections(...)) instead")]
    pub fn max_tcp_connections(self, max: usize) -> Self {
        self.tcp(|t| t.max_connections(max))
    }

    /// Set the active inbound TCP cap across all published ports; zero selects unlimited.
    #[deprecated(note = "use .tcp(|t| t.max_inbound_connections(...)) instead")]
    pub fn max_inbound_tcp_connections(self, max: usize) -> Self {
        self.tcp(|t| t.max_inbound_connections(max))
    }

    /// Set the UDP relay session limit; zero selects unlimited. Defaults to unlimited for single-tenant and 1024 for multi-tenant.
    #[deprecated(note = "use .udp(|u| u.max_connections(...)) instead")]
    pub fn max_udp_connections(self, max: usize) -> Self {
        self.udp(|u| u.max_connections(max))
    }

    /// Set the accept-queue depth for published TCP port listeners. Defaults to 1024.
    ///
    /// Valid values are `1..=i32::MAX`; anything else records
    /// [`BuildError::InvalidTcpAcceptQueueSize`]. The host kernel clamps the request to its own
    /// ceiling (`net.core.somaxconn` on Linux, `kern.ipc.somaxconn` on macOS).
    #[deprecated(note = "use .tcp(|t| t.accept_queue_size(...)) instead")]
    pub fn tcp_accept_queue_size(self, size: u32) -> Self {
        self.tcp(|t| t.accept_queue_size(size))
    }

    /// Configure TCP relay and connection settings via a closure.
    pub fn tcp(mut self, configure: impl FnOnce(TcpBuilder) -> TcpBuilder) -> Self {
        let tcp = configure(TcpBuilder {
            config: self.config.tcp,
            errors: Vec::new(),
        });
        self.errors.extend(tcp.errors);
        self.config.tcp = tcp.config;
        self
    }

    /// Configure UDP relay settings via a closure.
    pub fn udp(mut self, configure: impl FnOnce(UdpBuilder) -> UdpBuilder) -> Self {
        let udp = configure(UdpBuilder {
            config: self.config.udp,
        });
        self.config.udp = udp.build();
        self
    }

    /// Set guest interface overrides.
    pub fn interface(mut self, overrides: InterfaceOverrides) -> Self {
        self.config.interface = overrides;
        self
    }

    /// Set the IPv4 pool used to derive per-sandbox `/30` guest subnets.
    ///
    /// The default is `172.16.0.0/12`. Pools must be at least `/30`.
    pub fn ipv4_pool(mut self, pool: Ipv4Network) -> Self {
        if pool.prefix() > 30 {
            self.errors.push(BuildError::InvalidIpv4Pool {
                raw: pool.to_string(),
            });
        } else {
            self.config.interface.ipv4_pool = Some(pool);
        }
        self
    }

    /// Set the IPv6 pool used to derive per-sandbox `/64` guest prefixes.
    ///
    /// The default is `fd42:6d73:62::/48`. Pools must be at least `/64`.
    pub fn ipv6_pool(mut self, pool: Ipv6Network) -> Self {
        if pool.prefix() > 64 {
            self.errors.push(BuildError::InvalidIpv6Pool {
                raw: pool.to_string(),
            });
        } else {
            self.config.interface.ipv6_pool = Some(pool);
        }
        self
    }

    /// Add a NAT64 `/96` prefix.
    ///
    /// Destinations inside NAT64 prefixes are evaluated against both
    /// their IPv6 address and the embedded IPv4 address. The well-known
    /// `64:ff9b::/96` prefix is configured by default.
    pub fn nat64_prefix(mut self, prefix: Ipv6Network) -> Self {
        if prefix.prefix() != 96 {
            self.errors.push(BuildError::InvalidNat64Prefix {
                raw: prefix.to_string(),
            });
        } else if !self.config.nat64_prefixes.contains(&prefix) {
            self.config.nat64_prefixes.push(prefix);
        }

        self
    }

    /// Whether to ship the host's trusted root CAs into the guest at
    /// boot. Default: false. Opt in when running behind a corporate
    /// TLS-inspecting proxy (Cloudflare Warp Zero Trust, Zscaler,
    /// Netskope, ...) whose gateway CA is trusted on the host but
    /// unknown to the guest's stock Mozilla bundle.
    pub fn trust_host_cas(mut self, enabled: bool) -> Self {
        self.config.trust_host_cas = enabled;
        self
    }

    /// Configure HTTP responses to denied requests.
    pub fn http(mut self, configure: impl FnOnce(HttpBuilder) -> HttpBuilder) -> Self {
        let http = configure(HttpBuilder {
            config: self.config.http,
            explicit: false,
        });
        self.http_override |= http.explicit;
        self.config.http = http.build();
        self
    }

    /// Configure egress and ingress traffic rate limits. Applies on the next
    /// sandbox start.
    ///
    /// ```ignore
    /// .rate_limiter(|r| r
    ///     .egress(|r| r
    ///         .bandwidth(1.mib(), Duration::from_secs(1))
    ///         .ops(1_000, Duration::from_secs(1)))
    /// )
    /// ```
    pub fn rate_limiter(
        mut self,
        f: impl FnOnce(NetworkRateLimiterBuilder) -> NetworkRateLimiterBuilder,
    ) -> Self {
        match f(NetworkRateLimiterBuilder::new()).build() {
            Ok(limiter) => self.config.rate_limiter = Some(limiter),
            Err(err) => self.errors.push(err),
        }
        self
    }

    /// Consume the builder and return the configuration.
    ///
    /// Surfaces the first [`BuildError`] accumulated by any nested
    /// builder (currently [`DnsBuilder`]). Errors stored on the
    /// network builder itself flow through here too.
    pub fn build(mut self) -> Result<NetworkConfig, BuildError> {
        if let Some(err) = self.errors.drain(..).next() {
            return Err(err);
        }
        if let Some(prefix) = self
            .config
            .nat64_prefixes
            .iter()
            .find(|prefix| prefix.prefix() != 96)
        {
            return Err(BuildError::InvalidNat64Prefix {
                raw: prefix.to_string(),
            });
        }
        if self.config.tls.enabled
            && (self.config.tls.intercept_ca.cert_path.is_some()
                != self.config.tls.intercept_ca.key_path.is_some())
        {
            return Err(BuildError::IncompleteInterceptCaConfig);
        }
        self.config.secrets.validate()?;
        Ok(self.config)
    }
}

impl DnsBuilder {
    /// Start building DNS configuration with defaults.
    pub fn new() -> Self {
        Self {
            config: DnsConfig::default(),
            policy_fields: DNS_POLICY_FIELDS.into_iter().collect(),
        }
    }

    fn from_config(config: DnsConfig) -> Self {
        Self {
            config,
            policy_fields: BTreeSet::new(),
        }
    }

    /// Enable or disable DNS rebinding protection. Default: true.
    pub fn rebind_protection(mut self, enabled: bool) -> Self {
        self.config.rebind_protection = enabled;
        self.policy_fields.insert("dns.rebind_protection");
        self
    }

    /// Set the upstream nameservers to forward queries to. When one or
    /// more are set, the interceptor uses these instead of the
    /// nameservers in the host's `/etc/resolv.conf`. Replaces any
    /// previously-set nameservers. Each element is any type convertible
    /// into [`Nameserver`] (`SocketAddr`, `IpAddr`, or a parsed
    /// string via `"dns.google:53".parse::<Nameserver>()?`).
    pub fn nameservers<I>(mut self, nameservers: I) -> Self
    where
        I: IntoIterator,
        I::Item: Into<Nameserver>,
    {
        self.config.nameservers = nameservers.into_iter().map(Into::into).collect();
        self.policy_fields.insert("dns.nameservers");
        self
    }

    /// Set the per-DNS-query timeout in milliseconds. Default: 5000.
    pub fn query_timeout_ms(mut self, ms: u64) -> Self {
        self.config.query_timeout_ms = ms;
        self.policy_fields.insert("dns.query_timeout_ms");
        self
    }

    /// Consume the builder and return the configuration.
    pub fn build(self) -> DnsConfig {
        self.config
    }
}

impl Default for DnsBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl TlsBuilder {
    /// Start building TLS configuration.
    pub fn new() -> Self {
        Self {
            config: TlsConfig {
                enabled: true,
                ..TlsConfig::default()
            },
            policy_fields: TLS_POLICY_FIELDS.into_iter().collect(),
        }
    }

    fn from_config(config: TlsConfig) -> Self {
        Self {
            config,
            policy_fields: BTreeSet::new(),
        }
    }

    /// Enable or disable TLS interception while retaining the remaining TLS settings.
    pub fn enabled(mut self, enabled: bool) -> Self {
        self.config.enabled = enabled;
        self.policy_fields.insert("tls.enabled");
        self
    }

    /// Add a domain to the bypass list (no MITM). Supports `*.suffix` wildcards.
    pub fn bypass(mut self, pattern: impl Into<String>) -> Self {
        self.config.bypass.push(pattern.into());
        self
    }

    /// Enable or disable upstream server certificate verification.
    pub fn verify_upstream(mut self, verify: bool) -> Self {
        self.config.verify_upstream = verify;
        self.policy_fields.insert("tls.verify_upstream");
        self
    }

    /// Enable or disable upstream server certificate verification only
    /// when the upstream SNI matches `pattern`.
    ///
    /// Pattern syntax matches [`Self::bypass`]: exact hosts and `*.suffix`
    /// wildcards are supported.
    pub fn verify_upstream_for(mut self, pattern: impl Into<String>, verify: bool) -> Self {
        self.config
            .scoped_verify_upstream
            .push(ScopedVerifyUpstream {
                pattern: pattern.into(),
                verify,
            });
        self
    }

    /// Set the ports to intercept.
    pub fn intercepted_ports(mut self, ports: Vec<u16>) -> Self {
        self.config.intercepted_ports = ports;
        self.policy_fields.insert("tls.intercepted_ports");
        self
    }

    /// Enable or disable QUIC blocking on intercepted ports.
    pub fn block_quic(mut self, block: bool) -> Self {
        self.config.block_quic_on_intercept = block;
        self.policy_fields.insert("tls.block_quic_on_intercept");
        self
    }

    /// Add a CA certificate PEM file to trust for upstream server verification.
    ///
    /// Useful when the upstream server uses a self-signed or private CA certificate.
    /// Can be called multiple times to add several CAs.
    pub fn upstream_ca_cert(mut self, path: impl Into<PathBuf>) -> Self {
        self.config.upstream_ca_cert.push(path.into());
        self
    }

    /// Add a CA certificate PEM file to trust for upstream server verification
    /// only when the upstream SNI matches `pattern`.
    ///
    /// Pattern syntax matches [`Self::bypass`]: exact hosts and `*.suffix`
    /// wildcards are supported. Can be called multiple times to add several
    /// CAs for the same host pattern.
    pub fn upstream_ca_cert_for(
        mut self,
        pattern: impl Into<String>,
        path: impl Into<PathBuf>,
    ) -> Self {
        self.config
            .scoped_upstream_ca_cert
            .push(ScopedUpstreamCaCert {
                pattern: pattern.into(),
                path: path.into(),
            });
        self
    }

    /// Set a custom interception CA certificate PEM file path.
    pub fn intercept_ca_cert(mut self, path: impl Into<PathBuf>) -> Self {
        self.config.intercept_ca.cert_path = Some(path.into());
        self.policy_fields.insert("tls.intercept_ca.cert_path");
        self
    }

    /// Set a custom interception CA private key PEM file path.
    pub fn intercept_ca_key(mut self, path: impl Into<PathBuf>) -> Self {
        self.config.intercept_ca.key_path = Some(path.into());
        self.policy_fields.insert("tls.intercept_ca.key_path");
        self
    }

    /// Consume the builder and return the configuration.
    pub fn build(self) -> TlsConfig {
        self.config
    }
}

impl SecretsBuilder {
    /// Set the default action for placeholders that cannot be substituted or passed through.
    pub fn violation_action(mut self, action: SecretViolationAction) -> Self {
        self.violation_action = Some(action);
        self
    }

    /// Allow a host to receive unchanged secret placeholders by default.
    ///
    /// Exact hosts, `*.example.com`, and `*` are accepted. Repeated calls are
    /// additive. An explicit per-secret blocking action overrides this default.
    pub fn allow_placeholders_for(self, host: impl AsRef<str>) -> Self {
        self.passthrough_hosts([host])
    }

    /// Add several hosts to the sandbox-wide placeholder passthrough list.
    pub fn passthrough_hosts(mut self, hosts: impl IntoIterator<Item = impl AsRef<str>>) -> Self {
        self.passthrough_hosts.extend(
            hosts
                .into_iter()
                .map(|host| HostPattern::parse(host.as_ref())),
        );
        self
    }
}

impl SecretBuilder {
    /// Start building a secret.
    pub fn new() -> Self {
        Self {
            error: None,
            env_var: None,
            value: None,
            source: None,
            placeholder: None,
            allowed_hosts: Vec::new(),
            substitution: SecretSubstitution::default(),
            passthrough_hosts: Vec::new(),
            violation_action: None,
            require_tls_identity: true,
        }
    }

    /// Set the environment variable to expose the placeholder as (required).
    ///
    /// Names must be non-empty and must not contain `=` or NUL. They are
    /// not restricted to shell-identifier syntax.
    pub fn env(mut self, var: impl Into<String>) -> Self {
        self.env_var = Some(var.into());
        self
    }

    /// Set the secret value inline (mutually exclusive with [`source`](Self::source)).
    ///
    /// Prefer [`source`](Self::source) for durable local configs: an inline
    /// value is persisted verbatim in the sandbox spec, whereas a local sandbox
    /// keeps only the source reference.
    pub fn value(mut self, value: impl Into<String>) -> Self {
        self.value = Some(value.into());
        self
    }

    /// Resolve the value from a host-side source reference
    /// (mutually exclusive with [`value`](Self::value)).
    ///
    /// A local sandbox config records only the reference, and the value is
    /// read from the host environment when the sandbox starts. On microsandbox
    /// cloud, the value is read from the caller's environment when the sandbox
    /// is created and sent like a value set with [`value`](Self::value).
    pub fn source(mut self, source: SecretSource) -> Self {
        self.source = Some(source);
        self
    }

    /// Set a custom placeholder string.
    ///
    /// Placeholders must be non-empty, at most 1024 bytes, and must not
    /// contain NUL, CR, or LF.
    /// If not set, auto-generated as `$MSB_<env_var>`.
    pub fn placeholder(mut self, placeholder: impl Into<String>) -> Self {
        self.placeholder = Some(placeholder.into());
        self
    }

    /// Add a host allowed to receive the substituted secret value.
    ///
    /// Once the secret's host and TLS identity checks pass, this host may also
    /// receive unchanged placeholders outside enabled substitution locations.
    ///
    /// `*.example.com` matches the domain and its subdomains. Use
    /// [`allow_any_host_dangerous`](Self::allow_any_host_dangerous) for `*`.
    pub fn allow(mut self, host: impl AsRef<str>) -> Self {
        let host = host.as_ref();
        if host == "*" {
            self.error = Some(BuildError::InvalidSecretDeclaration(
                "use .allow_any_host_dangerous(true) for an explicit any-host secret",
            ));
            return self;
        }
        self.allowed_hosts.push(HostPattern::parse(host));
        self
    }

    /// Allow for any host. **Dangerous**: secret can be exfiltrated to any
    /// destination. Requires explicit acknowledgment.
    pub fn allow_any_host_dangerous(mut self, i_understand_the_risk: bool) -> Self {
        if i_understand_the_risk {
            self.allowed_hosts.push(HostPattern::Any);
        }
        self
    }

    /// Allow a host to receive the unchanged placeholder where substitution does not apply.
    ///
    /// Exact hosts, `*.example.com`, and `*` are accepted. Repeated calls are additive.
    /// Enabled substitution locations still receive the real secret on allowed hosts.
    pub fn allow_placeholder_for(mut self, host: impl AsRef<str>) -> Self {
        self.passthrough_hosts
            .push(HostPattern::parse(host.as_ref()));
        self
    }

    /// Deprecated alias for [`allow_placeholder_for`](Self::allow_placeholder_for).
    #[deprecated(note = "use allow_placeholder_for instead")]
    pub fn allow_passthrough_for(self, host: impl AsRef<str>) -> Self {
        self.allow_placeholder_for(host)
    }

    /// Set the blocking action for this secret.
    pub fn violation_action(mut self, action: SecretViolationAction) -> Self {
        self.violation_action = Some(action);
        self
    }

    /// Require verified TLS identity before substituting (default: true).
    pub fn require_tls_identity(mut self, enabled: bool) -> Self {
        self.require_tls_identity = enabled;
        self
    }

    /// Configure header substitution (default: true).
    pub fn substitute_in_headers(mut self, enabled: bool) -> Self {
        self.substitution.headers = enabled;
        self
    }

    /// Restrict header substitution to specific header field names.
    ///
    /// Enables header substitution and substitutes the placeholder only in the
    /// named fields (matched ASCII case-insensitively). Passing an empty list
    /// restores the default of substituting in every header field. Names must
    /// be valid HTTP field names.
    ///
    /// Prefer restricting to the intended credential header (for example
    /// `authorization`). Substituting in every header lets an untrusted guest
    /// put the placeholder in a header the upstream host echoes back, which
    /// can leak the real secret to the guest through that response.
    pub fn substitute_in_header_fields(
        mut self,
        fields: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.substitution.headers = true;
        self.substitution.header_fields = fields.into_iter().map(Into::into).collect();
        self
    }

    /// Configure query parameter substitution (default: false).
    pub fn substitute_in_query(mut self, enabled: bool) -> Self {
        self.substitution.query = enabled;
        self
    }

    /// Configure HTTP/1 body substitution (default: false).
    ///
    /// Fixed-length bodies up to 16 MiB update `Content-Length`; larger
    /// fixed-length bodies are blocked. Chunked bodies are decoded and
    /// re-encoded with fresh chunk sizes. Encoded bodies pass through
    /// unchanged.
    pub fn substitute_in_body(mut self, enabled: bool) -> Self {
        self.substitution.body = enabled;
        self
    }

    /// Consume the builder and return a [`SecretEntry`].
    ///
    /// Exactly one of [`value`](Self::value) or [`source`](Self::source) must
    /// be set. A source-backed entry carries an empty durable value; it is
    /// resolved host-side at spawn time.
    pub fn build(self) -> Result<SecretEntry, BuildError> {
        self.build_at(0)
    }

    fn build_at(self, index: usize) -> Result<SecretEntry, BuildError> {
        if let Some(error) = self.error {
            return Err(error);
        }
        let env_var = self
            .env_var
            .ok_or(BuildError::InvalidSecretDeclaration(".env() is required"))?;
        if self.value.is_some() == self.source.is_some() {
            return Err(BuildError::InvalidSecretDeclaration(
                "exactly one of .value() or .source() is required",
            ));
        }
        let placeholder = self
            .placeholder
            .unwrap_or_else(|| microsandbox_utils::secret::default_placeholder(&env_var));

        let entry = SecretEntry {
            env_var,
            value: Zeroizing::new(self.value.unwrap_or_default()),
            source: self.source,
            placeholder,
            allowed_hosts: self.allowed_hosts,
            substitution: self.substitution,
            passthrough_hosts: self.passthrough_hosts,
            violation_action: self.violation_action,
            require_tls_identity: self.require_tls_identity,
        };
        entry.validate(index)?;
        Ok(entry)
    }
}

impl NetworkRateLimiterBuilder {
    fn new() -> Self {
        Self::default()
    }

    /// Limit guest-to-runtime (egress) traffic.
    pub fn egress(mut self, f: impl FnOnce(RateLimiterBuilder) -> RateLimiterBuilder) -> Self {
        match f(RateLimiterBuilder::new(NetworkRateLimitDirection::Egress)).build() {
            Ok(limiter) => self.config.egress = Some(limiter),
            Err(err) => self.errors.push(err),
        }
        self
    }

    /// Limit runtime-to-guest (ingress) traffic.
    pub fn ingress(mut self, f: impl FnOnce(RateLimiterBuilder) -> RateLimiterBuilder) -> Self {
        match f(RateLimiterBuilder::new(NetworkRateLimitDirection::Ingress)).build() {
            Ok(limiter) => self.config.ingress = Some(limiter),
            Err(err) => self.errors.push(err),
        }
        self
    }

    /// Consume the builder and return both configured directions.
    pub fn build(mut self) -> Result<NetworkRateLimiterConfig, BuildError> {
        if let Some(error) = self.errors.drain(..).next() {
            return Err(error);
        }
        if self.config.egress.is_none() && self.config.ingress.is_none() {
            return Err(BuildError::EmptyNetworkRateLimiter);
        }
        Ok(self.config)
    }
}

impl RateLimiterBuilder {
    fn new(direction: NetworkRateLimitDirection) -> Self {
        Self {
            direction,
            bandwidth: None,
            ops: None,
            bandwidth_burst: None,
            ops_burst: None,
            refill_error: None,
        }
    }

    /// Cap bandwidth at `size` bytes per `refill_time`.
    ///
    /// `refill_time` must be at least one millisecond and exactly representable
    /// as a whole number of milliseconds.
    ///
    /// ```ignore
    /// .bandwidth(1.mib(), Duration::from_secs(1))
    /// ```
    pub fn bandwidth(mut self, size: impl Into<Bytes>, refill_time: Duration) -> Self {
        match refill_time_ms(refill_time) {
            Ok(refill_time_ms) => {
                self.bandwidth = Some(TokenBucketConfig {
                    size: size.into().as_u64(),
                    refill_time_ms,
                    one_time_burst: 0,
                });
            }
            Err(error) => {
                self.refill_error.get_or_insert(("bandwidth", error));
            }
        }
        self
    }

    /// Grant a one-time startup burst of `burst` bytes on top of the
    /// bandwidth bucket. Requires [`bandwidth`](Self::bandwidth).
    pub fn bandwidth_burst(mut self, burst: impl Into<Bytes>) -> Self {
        self.bandwidth_burst = Some(burst.into().as_u64());
        self
    }

    /// Cap packet rate at `count` frames per `refill_time`.
    ///
    /// `refill_time` must be at least one millisecond and exactly representable
    /// as a whole number of milliseconds.
    ///
    /// ```ignore
    /// .ops(1_000, Duration::from_secs(1))
    /// ```
    pub fn ops(mut self, count: u64, refill_time: Duration) -> Self {
        match refill_time_ms(refill_time) {
            Ok(refill_time_ms) => {
                self.ops = Some(TokenBucketConfig {
                    size: count,
                    refill_time_ms,
                    one_time_burst: 0,
                });
            }
            Err(error) => {
                self.refill_error.get_or_insert(("ops", error));
            }
        }
        self
    }

    /// Grant a one-time startup burst of `count` frames on top of the ops
    /// bucket. Requires [`ops`](Self::ops).
    pub fn ops_burst(mut self, count: u64) -> Self {
        self.ops_burst = Some(count);
        self
    }

    /// Consume the builder and return the validated configuration.
    pub fn build(self) -> Result<RateLimiterConfig, BuildError> {
        let direction = self.direction;
        if let Some((bucket, error)) = self.refill_error {
            return Err(match error {
                RefillTimeError::TooShort => {
                    BuildError::RateLimitRefillTooShort { direction, bucket }
                }
                RefillTimeError::Precision => {
                    BuildError::RateLimitRefillPrecision { direction, bucket }
                }
                RefillTimeError::TooLong => {
                    BuildError::RateLimitRefillTooLong { direction, bucket }
                }
            });
        }

        let mut config = RateLimiterConfig {
            bandwidth: self.bandwidth,
            ops: self.ops,
        };
        if let Some(burst) = self.bandwidth_burst {
            let Some(bandwidth) = &mut config.bandwidth else {
                return Err(BuildError::RateLimitBurstWithoutBucket {
                    direction,
                    bucket: "bandwidth",
                });
            };
            bandwidth.one_time_burst = burst;
        }
        if let Some(burst) = self.ops_burst {
            let Some(ops) = &mut config.ops else {
                return Err(BuildError::RateLimitBurstWithoutBucket {
                    direction,
                    bucket: "ops",
                });
            };
            ops.one_time_burst = burst;
        }

        config
            .validate()
            .map_err(|source| BuildError::InvalidRateLimitConfig { direction, source })?;
        Ok(config)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Convert a refill interval to its exact whole-millisecond wire value.
fn refill_time_ms(refill_time: Duration) -> Result<u64, RefillTimeError> {
    if refill_time < Duration::from_millis(1) {
        return Err(RefillTimeError::TooShort);
    }
    let refill_time_ms =
        u64::try_from(refill_time.as_millis()).map_err(|_| RefillTimeError::TooLong)?;
    if !refill_time.subsec_nanos().is_multiple_of(1_000_000) {
        return Err(RefillTimeError::Precision);
    }
    Ok(refill_time_ms)
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Default for NetworkBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl Default for TlsBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl Default for SecretBuilder {
    fn default() -> Self {
        Self::new()
    }
}
//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(deprecated)]
    fn deprecated_tcp_builder_delegates_to_the_new_name() {
        let canonical_last = NetworkBuilder::new()
            .max_connections(0)
            .max_tcp_connections(64)
            .build()
            .unwrap();
        assert_eq!(
            canonical_last.tcp.max_connections,
            Some(ConnectionLimit::from(64))
        );
        let legacy_last = NetworkBuilder::new()
            .max_tcp_connections(64)
            .max_connections(0)
            .build()
            .unwrap();
        assert_eq!(
            legacy_last.tcp.max_connections,
            Some(ConnectionLimit::Unlimited)
        );
        let config = NetworkBuilder::new()
            .max_connections(0)
            .max_udp_connections(7)
            .build()
            .unwrap();
        assert_eq!(config.tcp.max_connections, Some(ConnectionLimit::Unlimited));
        assert_eq!(config.udp.max_connections, Some(ConnectionLimit::from(7)));
        assert!(
            NetworkBuilder::new()
                .max_tcp_connections(1)
                .max_tcp_connections(2)
                .build()
                .is_ok()
        );
    }

    #[test]
    fn tcp_accept_queue_size_is_unset_by_default_and_rejects_out_of_range_values() {
        assert_eq!(
            NetworkBuilder::new().build().unwrap().tcp.accept_queue_size,
            None
        );
        let config = NetworkBuilder::new()
            .tcp(|t| t.accept_queue_size(4096))
            .build()
            .unwrap();
        assert_eq!(
            config.tcp.accept_queue_size.map(TcpAcceptQueueSize::get),
            Some(4096)
        );

        for invalid in [0, TcpAcceptQueueSize::MAX + 1] {
            let err = NetworkBuilder::new()
                .tcp(|t| t.accept_queue_size(invalid))
                .build()
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    BuildError::InvalidTcpAcceptQueueSize { source } if source.value == invalid
                ),
                "{invalid}: {err}"
            );
        }
    }

    #[test]
    #[allow(deprecated)]
    fn tcp_closure_builder_merges_with_flat_setters_and_validates() {
        let config = NetworkBuilder::new()
            .max_tcp_connections(64)
            .tcp(|t| {
                t.max_inbound_connections(16)
                    .accept_queue_size(2048)
                    .nagle(true)
            })
            .build()
            .unwrap();
        assert_eq!(config.tcp.max_connections, Some(ConnectionLimit::from(64)));
        assert_eq!(
            config.tcp.max_inbound_connections,
            Some(ConnectionLimit::from(16))
        );
        assert_eq!(
            config.tcp.accept_queue_size.map(TcpAcceptQueueSize::get),
            Some(2048)
        );
        assert_eq!(config.tcp.nagle, Some(true));

        let config = NetworkBuilder::new()
            .udp(|u| u.max_connections(32))
            .build()
            .unwrap();
        assert_eq!(config.udp.max_connections, Some(ConnectionLimit::from(32)));

        let err = NetworkBuilder::new()
            .tcp(|t| t.accept_queue_size(0))
            .build()
            .unwrap_err();
        assert!(matches!(
            err,
            BuildError::InvalidTcpAcceptQueueSize { source } if source.value == 0
        ));
    }

    /// Network builder happy path returns the config unchanged.
    #[test]
    fn network_builder_happy_path_returns_config() {
        let cfg = NetworkBuilder::new()
            .dns(|d| d.rebind_protection(false))
            .build()
            .unwrap();
        assert!(!cfg.dns.rebind_protection);
    }

    #[test]
    fn network_builder_preserves_explicit_large_caps() {
        for limit in [10000, usize::MAX] {
            let config = NetworkBuilder::new()
                .tcp(|t| t.max_connections(limit))
                .build()
                .unwrap();
            assert_eq!(
                config.tcp.max_connections,
                Some(ConnectionLimit::from(limit))
            );
        }
    }

    #[test]
    fn network_builder_rejects_incomplete_intercept_ca_config() {
        let err = NetworkBuilder::new()
            .tls(|t| t.intercept_ca_cert("/tmp/ca.crt"))
            .build()
            .unwrap_err();

        assert!(matches!(err, BuildError::IncompleteInterceptCaConfig));
    }

    #[test]
    fn network_builder_rejects_non_96_nat64_prefix() {
        let err = NetworkBuilder::new()
            .nat64_prefix("64:ff9b::/64".parse().unwrap())
            .build()
            .unwrap_err();

        assert!(matches!(err, BuildError::InvalidNat64Prefix { .. }));
    }

    #[test]
    fn port_bind_sets_host_bind() {
        let bind = "0.0.0.0".parse().unwrap();
        let cfg = NetworkBuilder::new()
            .port_bind(bind, 8080, 80)
            .port_udp_bind(bind, 5353, 53)
            .build()
            .unwrap();

        assert_eq!(cfg.ports[0].host_bind, bind);
        assert_eq!(cfg.ports[0].host_port, 8080);
        assert_eq!(cfg.ports[0].guest_port, 80);
        assert_eq!(cfg.ports[0].protocol, PortProtocol::Tcp);
        assert_eq!(cfg.ports[1].host_bind, bind);
        assert_eq!(cfg.ports[1].protocol, PortProtocol::Udp);
    }

    #[test]
    fn port_helpers_default_to_loopback() {
        let cfg = NetworkBuilder::new()
            .port(8080, 80)
            .port_udp(5353, 53)
            .build()
            .unwrap();

        assert_eq!(
            cfg.ports[0].host_bind,
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        );
        assert_eq!(cfg.ports[0].protocol, PortProtocol::Tcp);
        assert_eq!(
            cfg.ports[1].host_bind,
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        );
        assert_eq!(cfg.ports[1].protocol, PortProtocol::Udp);
    }

    #[test]
    fn outbound_proxy_defaults_to_none() {
        let cfg = NetworkBuilder::new().build().unwrap();
        assert_eq!(cfg.outbound_proxy, None);
    }

    #[test]
    fn network_builder_sets_strict_mode() {
        let cfg = NetworkBuilder::new().strict(true).build().unwrap();
        assert!(cfg.strict);
    }

    #[test]
    fn network_builder_sets_global_violation_action() {
        let cfg = NetworkBuilder::new()
            .secret_violation_action(SecretViolationAction::BlockAndTerminate)
            .build()
            .unwrap();

        assert_eq!(
            cfg.secrets.violation_action,
            SecretViolationAction::BlockAndTerminate
        );
    }

    #[test]
    #[allow(deprecated)] // Exercise the retained alias alongside the preferred name.
    fn secret_builder_sets_passthrough_and_violation_policies() {
        let secret = SecretBuilder::new()
            .env("TOKEN")
            .value("secret-value")
            .allow("api.github.com")
            .allow_placeholder_for("api.anthropic.com")
            .allow_passthrough_for("*.anthropic.com")
            .violation_action(SecretViolationAction::BlockAndTerminate)
            .build()
            .unwrap();

        assert_eq!(
            secret.violation_action,
            Some(SecretViolationAction::BlockAndTerminate),
        );
        assert_eq!(
            secret.passthrough_hosts,
            vec![
                HostPattern::Exact("api.anthropic.com".into()),
                HostPattern::Wildcard("*.anthropic.com".into()),
            ],
        );
    }

    #[test]
    fn secret_declaration_errors_reach_the_parent_builder() {
        for secret in [
            SecretBuilder::new().value("redacted").allow("example.com"),
            SecretBuilder::new().env("TOKEN").allow("example.com"),
            SecretBuilder::new()
                .env("TOKEN")
                .value("redacted")
                .allow("*")
                .allow("example.com"),
        ] {
            let error = NetworkBuilder::new()
                .secret(|_| secret)
                .build()
                .unwrap_err();
            assert!(matches!(error, BuildError::InvalidSecretDeclaration(_)));
            assert!(!error.to_string().contains("redacted"));
        }
    }

    #[test]
    fn secret_builder_rejects_empty_allowed_hosts() {
        let error = SecretBuilder::new()
            .env("TOKEN")
            .value("secret-value")
            .build()
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("at least one allowed host is required")
        );
    }

    #[test]
    fn secret_builder_source_yields_reference_and_empty_value() {
        let secret = SecretBuilder::new()
            .env("API_KEY")
            .source(SecretSource::Env {
                var: "HOST_API_KEY".into(),
            })
            .allow("api.example.com")
            .build()
            .unwrap();

        assert!(secret.value.is_empty());
        assert_eq!(
            secret.source,
            Some(SecretSource::Env {
                var: "HOST_API_KEY".into()
            })
        );

        // Serialized durable form carries the reference, not a value.
        let json = serde_json::to_string(&secret).unwrap();
        assert!(json.contains("\"var\":\"HOST_API_KEY\""));
    }

    #[test]
    fn secret_builder_rejects_both_value_and_source() {
        let error = SecretBuilder::new()
            .env("API_KEY")
            .value("inline")
            .source(SecretSource::Env {
                var: "HOST_API_KEY".into(),
            })
            .allow("api.example.com")
            .build()
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("exactly one of .value() or .source()")
        );
    }

    #[test]
    fn network_builder_rejects_invalid_secret_config() {
        let err = NetworkBuilder::new()
            .secret_entry(SecretEntry {
                env_var: "API=KEY".into(),
                value: Zeroizing::new("secret-value".into()),
                source: None,
                placeholder: "$MSB_API_KEY".into(),
                allowed_hosts: vec![HostPattern::Exact("api.example.com".into())],
                substitution: SecretSubstitution::default(),
                passthrough_hosts: Vec::new(),
                violation_action: None,
                require_tls_identity: true,
            })
            .build()
            .unwrap_err();

        assert!(err.to_string().contains("env_var must not contain `=`"));
    }

    #[test]
    fn rate_limiter_builder_sets_buckets_and_bursts() {
        use microsandbox_utils::size::SizeExt;

        let cfg = NetworkBuilder::new()
            .rate_limiter(|r| {
                r.egress(|r| {
                    r.bandwidth(1.mib(), Duration::from_secs(1))
                        .bandwidth_burst(512.kib())
                        .ops(1_000, Duration::from_secs(1))
                        .ops_burst(500)
                })
                .ingress(|r| r.bandwidth(2.mib(), Duration::from_millis(500)))
            })
            .build()
            .unwrap();

        let rate_limiter = cfg.rate_limiter.unwrap();
        let egress = rate_limiter.egress.unwrap();
        let bandwidth = egress.bandwidth.unwrap();
        assert_eq!(bandwidth.size, 1024 * 1024);
        assert_eq!(bandwidth.refill_time_ms, 1000);
        assert_eq!(bandwidth.one_time_burst, 512 * 1024);
        let ops = egress.ops.unwrap();
        assert_eq!(ops.size, 1_000);
        assert_eq!(ops.refill_time_ms, 1000);
        assert_eq!(ops.one_time_burst, 500);

        let ingress = rate_limiter.ingress.unwrap();
        assert_eq!(ingress.bandwidth.unwrap().refill_time_ms, 500);
        assert!(ingress.ops.is_none());
    }

    #[test]
    fn rate_limiters_default_to_unlimited() {
        let cfg = NetworkBuilder::new().build().unwrap();
        assert!(cfg.rate_limiter.is_none());
    }

    #[test]
    fn rate_limiter_builder_rejects_empty_limiter() {
        let err = NetworkBuilder::new()
            .rate_limiter(|r| r.egress(|r| r))
            .build()
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "egress rate limiter: rate limiter must configure at least one of bandwidth or ops"
        );
    }

    #[test]
    fn network_rate_limiter_builder_rejects_missing_directions() {
        let err = NetworkBuilder::new()
            .rate_limiter(|r| r)
            .build()
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "rate limiter must configure at least one of egress or ingress"
        );
    }

    #[test]
    fn rate_limiter_builder_rejects_zero_size_and_unrepresentable_refill() {
        let err = NetworkBuilder::new()
            .rate_limiter(|r| r.ingress(|r| r.bandwidth(0u64, Duration::from_secs(1))))
            .build()
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "ingress rate limiter: bandwidth bucket: size must be greater than zero"
        );

        let err = NetworkBuilder::new()
            .rate_limiter(|r| r.egress(|r| r.ops(10, Duration::ZERO)))
            .build()
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "egress rate limiter: ops refill interval must be at least one millisecond"
        );

        let err = NetworkBuilder::new()
            .rate_limiter(|r| r.egress(|r| r.ops(10, Duration::from_micros(1_500))))
            .build()
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "egress rate limiter: ops refill interval must be a whole number of milliseconds"
        );
    }

    #[test]
    fn rate_limiter_builder_rejects_burst_without_bucket() {
        use microsandbox_utils::size::SizeExt;

        let err = NetworkBuilder::new()
            .rate_limiter(|r| r.egress(|r| r.bandwidth_burst(512.kib())))
            .build()
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "egress rate limiter: bandwidth_burst requires the bandwidth bucket"
        );

        let err = NetworkBuilder::new()
            .rate_limiter(|r| {
                r.ingress(|r| r.bandwidth(1.mib(), Duration::from_secs(1)).ops_burst(5))
            })
            .build()
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "ingress rate limiter: ops_burst requires the ops bucket"
        );
    }

    #[test]
    fn rate_limiter_builder_rejects_refill_interval_overflow() {
        let err = NetworkBuilder::new()
            .rate_limiter(|r| r.egress(|r| r.ops(10, Duration::MAX)))
            .build()
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "egress rate limiter: ops refill interval overflows u64 milliseconds"
        );
    }
}
