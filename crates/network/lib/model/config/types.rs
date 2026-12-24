//! Serializable network configuration types.
//!
//! These types represent the user-facing declarative network configuration
//! for sandbox networking. Designed for the smoltcp in-process engine.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::{NonZeroU32, NonZeroUsize};

use ipnetwork::{Ipv4Network, Ipv6Network};
use microsandbox_types::{
    HttpConfig, NetworkRateLimiterConfig, TlsConfig, WELL_KNOWN_NAT64_PREFIX,
};
use serde::{Deserialize, Serialize};

use crate::dns::{Nameserver, ParseNameserverError};
use crate::policy::{Destination, DestinationGroup, Direction, NetworkPolicy, Protocol};
use crate::proxy::{OutboundProxy, ResolvedOutboundProxy};
use crate::secrets::config::SecretsConfig;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const HTTPS_PORT: u16 = 443;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Explicit connection limit, serialized as zero for unlimited or a positive cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "usize", into = "usize")]
pub enum ConnectionLimit {
    /// No connection-count cap.
    Unlimited,
    /// Maximum number of concurrent connections.
    Limited(NonZeroUsize),
}

/// Accept-queue depth requested for each published TCP port's host listener.
///
/// Valid values are `1..=i32::MAX`, the positive range `listen(2)` accepts. The host kernel clamps
/// the request to its own ceiling -- `net.core.somaxconn` on Linux (4096 by default),
/// `kern.ipc.somaxconn` on macOS (128 by default) -- so asking for more than the host allows is
/// not an error; it simply has no further effect until that ceiling is raised.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct TcpAcceptQueueSize(NonZeroU32);

/// A requested TCP accept queue size outside `1..=i32::MAX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("TCP accept queue size must be between 1 and {max}, got {value}", max = TcpAcceptQueueSize::MAX)]
pub struct InvalidTcpAcceptQueueSize {
    /// The rejected value.
    pub value: u32,
}

/// Complete network configuration for a sandbox.
///
/// Narrowed for the smoltcp in-process engine. Gateway, prefix length, and
/// other host-backend details are engine internals derived from the sandbox
/// slot — the user only specifies what matters: interface overrides, ports,
/// policy, DNS, TLS, and connection limits.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConfig {
    /// Whether networking is enabled for this sandbox.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Guest interface overrides. Unset fields derived from sandbox slot.
    #[serde(default)]
    pub interface: InterfaceOverrides,

    /// Host → guest port mappings.
    #[serde(default)]
    pub ports: Vec<PublishedPort>,

    /// Egress/ingress policy rules.
    #[serde(default)]
    pub policy: NetworkPolicy,

    /// DNS interception and filtering settings.
    #[serde(default)]
    pub dns: DnsConfig,

    /// TLS interception settings.
    #[serde(default)]
    pub tls: TlsConfig,

    /// Require hostname-based policy allows to use inspectable application authority. Enabled by default.
    #[serde(default = "default_true")]
    pub strict: bool,

    /// Secret injection settings.
    #[serde(default)]
    pub secrets: SecretsConfig,

    /// TCP connection cap. `None` uses the deployment profile's default.
    #[serde(default)]
    // Keep saved configurations readable by releases that predate the TCP-specific name.
    #[serde(rename = "max_connections", alias = "max_tcp_connections")]
    pub max_tcp_connections: Option<ConnectionLimit>,

    /// Active inbound TCP connection cap across published ports. Omitted uses the runtime default; zero is unlimited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_inbound_tcp_connections: Option<ConnectionLimit>,

    /// UDP relay session cap. Omitted is unlimited for single-tenant and 1024 for multi-tenant; zero means unlimited.
    #[serde(default)]
    pub max_udp_connections: Option<ConnectionLimit>,

    /// Accept-queue depth for published TCP port listeners. `None` uses [`TcpAcceptQueueSize::DEFAULT`].
    // Omitted when unset so launches that do not ask for it stay byte-identical for older runtimes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_accept_queue_size: Option<TcpAcceptQueueSize>,

    /// Enable Nagle batching on guest-facing TCP relays.
    /// `None` disables Nagle by default to avoid delayed-ACK stalls.
    // Omitted when unset so launches that do not ask for it stay byte-identical for older runtimes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_nagle: Option<bool>,

    /// Egress and ingress rate limits. `None` means unlimited in both directions.
    #[serde(default)]
    pub rate_limiter: Option<NetworkRateLimiterConfig>,

    /// NAT64 `/96` prefixes for policy classification.
    #[serde(default = "default_nat64_prefixes")]
    pub nat64_prefixes: Vec<Ipv6Network>,

    /// Ship the host's trusted root CAs into the guest at boot so outbound
    /// TLS works behind corporate MITM proxies (Cloudflare Warp Zero
    /// Trust, Zscaler, Netskope, etc.) whose gateway CA is installed on
    /// the host but not shipped in the Mozilla root bundle the guest OS
    /// uses. Opt-in: host trust is not copied into the guest unless
    /// this is explicitly enabled. Default: false.
    #[serde(default)]
    pub trust_host_cas: bool,

    /// HTTP denial response settings.
    #[serde(default)]
    pub http: HttpConfig,

    /// Proxy that all outbound sandbox connections are dialed through.
    ///
    /// Applies to TLS-intercepted and bypassed/plain TCP traffic. SOCKS5 also
    /// relays non-DNS UDP; SOCKS4 and HTTP CONNECT block it.
    #[serde(default)]
    pub outbound_proxy: Option<OutboundProxy>,
}

/// Operator-owned settings enforced for multi-tenant sandboxes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MultiTenantConfig {
    /// Upstream resolver IPs queried on port 53. Omission uses the public defaults.
    pub nameservers: Option<Vec<IpAddr>>,
}

/// Network configuration whose runtime-only values have been resolved.
#[doc(hidden)]
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ResolvedNetworkConfig {
    /// Declarative network configuration with source-backed secret injection
    /// values resolved for this launch.
    config: NetworkConfig,

    /// Fully resolved outbound proxy, including runtime authentication
    /// material when configured.
    outbound_proxy: Option<ResolvedOutboundProxy>,
}

/// Optional overrides for the guest interface.
///
/// If omitted, values are derived deterministically from the sandbox slot.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InterfaceOverrides {
    /// Guest MAC address. Default: derived from slot.
    #[serde(default)]
    pub mac: Option<[u8; 6]>,

    /// Interface MTU. Default: 1500.
    #[serde(default)]
    pub mtu: Option<u16>,

    /// Guest IPv4 address. Default: derived from slot within `ipv4_pool`.
    #[serde(default)]
    pub ipv4_address: Option<Ipv4Addr>,

    /// Guest IPv4 pool. Default: derived from slot (172.16.0.0/12 pool).
    #[serde(default)]
    pub ipv4_pool: Option<Ipv4Network>,

    /// Guest IPv6 address. Default: derived from slot within `ipv6_pool`.
    #[serde(default)]
    pub ipv6_address: Option<Ipv6Addr>,

    /// Guest IPv6 pool. Default: derived from slot (fd42:6d73:62::/48 pool).
    #[serde(default)]
    pub ipv6_pool: Option<Ipv6Network>,
}

/// DNS interception settings for the sandbox.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsConfig {
    /// Whether DNS rebinding protection is enabled.
    #[serde(default = "default_true")]
    pub rebind_protection: bool,

    /// Nameservers to forward DNS queries to. When empty, fall back to
    /// the `nameserver` entries in the host's `/etc/resolv.conf`. Set
    /// this to pin specific resolvers (e.g. `1.1.1.1:53`, `dns.google`)
    /// or to work around split-DNS / VPN setups where the host's
    /// resolv.conf is incomplete. Accepts IPs, `IP:PORT`, or hostnames
    /// (resolved once at startup via the host's OS resolver).
    #[serde(default)]
    pub nameservers: Vec<Nameserver>,

    /// Per-query timeout in milliseconds. Default: 5000.
    #[serde(default = "default_query_timeout_ms")]
    pub query_timeout_ms: u64,
}

/// A published port mapping between host and guest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishedPort {
    /// Host-side port to bind.
    pub host_port: u16,

    /// Guest-side port to forward to.
    pub guest_port: u16,

    /// Protocol (TCP or UDP).
    #[serde(default)]
    pub protocol: PortProtocol,

    /// Host address to bind. Defaults to loopback.
    #[serde(default = "default_host_bind")]
    pub host_bind: IpAddr,
}

/// Protocol for a published port.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum PortProtocol {
    /// TCP (default).
    #[default]
    #[serde(rename = "tcp", alias = "Tcp")]
    Tcp,

    /// UDP.
    #[serde(rename = "udp", alias = "Udp")]
    Udp,
}

/// One host, or a suffix that covers the name itself and everything below it.
/// Policy rules and TLS bypass entries both match this way.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HostnamePattern {
    name: String,
    is_suffix: bool,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl NetworkConfig {
    /// Hosts whose HTTPS connections strict hostname mode will refuse, written
    /// as in policy rules (`example.com`, `*.example.com`).
    ///
    /// Strict mode refuses a connection allowed only by hostname when it cannot
    /// inspect the request. HTTPS on port 443 therefore needs TLS interception,
    /// see [`Self::intercepts_https`], and a host must not bypass it.
    ///
    /// Hosts after an address rule that may decide the connection first are left
    /// out, because their addresses are not known until they are resolved.
    pub fn hosts_with_blocked_https(&self) -> Vec<String> {
        if !self.enabled || !self.strict {
            return Vec::new();
        }

        let bypass: Option<Vec<_>> = self.intercepts_https().then(|| {
            let patterns = self.tls.bypass.iter();
            patterns
                .map(|pattern| HostnamePattern::from_bypass(pattern))
                .collect()
        });
        let mut denied: Vec<HostnamePattern> = Vec::new();
        let mut blocked: Vec<HostnamePattern> = Vec::new();
        for rule in &self.policy.rules {
            let covers_https = matches!(rule.direction, Direction::Egress | Direction::Any)
                && (rule.protocols.is_empty() || rule.protocols.contains(&Protocol::Tcp))
                && (rule.ports.is_empty()
                    || rule.ports.iter().any(|range| range.contains(HTTPS_PORT)));
            if !covers_https {
                continue;
            }

            let target = match &rule.destination {
                Destination::Domain(domain) => HostnamePattern::new(domain.as_str(), false),
                Destination::DomainSuffix(suffix) => HostnamePattern::new(suffix.as_str(), true),
                Destination::Any | Destination::Group(DestinationGroup::Public) => break,
                Destination::Cidr(_) | Destination::Group(_) if rule.action.is_allow() => break,
                Destination::Cidr(_) | Destination::Group(_) => continue,
            };
            if rule.action.is_deny() {
                denied.push(target);
                continue;
            }

            let uninspected = match &bypass {
                Some(bypass) => target.overlap(bypass),
                None => vec![target],
            };
            for host in uninspected {
                // An earlier deny decides first, whatever strict mode would do.
                if !denied.iter().any(|deny| deny.covers(&host)) && !blocked.contains(&host) {
                    blocked.push(host);
                }
            }
        }
        blocked.iter().map(HostnamePattern::to_string).collect()
    }

    /// Whether TLS interception covers HTTPS on port 443.
    pub fn intercepts_https(&self) -> bool {
        self.tls.enabled && self.tls.intercepted_ports.contains(&HTTPS_PORT)
    }
}

impl HostnamePattern {
    fn new(name: &str, is_suffix: bool) -> Self {
        Self {
            name: name.to_string(),
            is_suffix,
        }
    }

    /// Normalize a TLS bypass entry as the runtime does.
    fn from_bypass(pattern: &str) -> Self {
        let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
        match pattern.strip_prefix("*.") {
            Some(suffix) => Self::new(suffix, true),
            None => Self::new(&pattern, false),
        }
    }

    /// Whether every host that `other` matches also matches this pattern.
    fn covers(&self, other: &Self) -> bool {
        if self.is_suffix {
            is_within(&other.name, &self.name)
        } else {
            self == other
        }
    }

    /// The hosts of this pattern that also match one of `patterns`.
    fn overlap(&self, patterns: &[Self]) -> Vec<Self> {
        if patterns.iter().any(|pattern| pattern.covers(self)) {
            return vec![self.clone()];
        }
        patterns
            .iter()
            .filter(|pattern| self.covers(pattern))
            .cloned()
            .collect()
    }
}

impl DnsConfig {
    /// Validate user-configured nameservers.
    ///
    /// Rejects port `0` even when a nameserver was constructed directly from a
    /// `SocketAddr`, enum variant, or deserialized from a spec patch rather
    /// than parsed via [`str::parse`].
    pub fn validate(&self) -> Result<(), ParseNameserverError> {
        for ns in &self.nameservers {
            if ns.port() == 0 {
                return Err(ParseNameserverError(ns.to_string()));
            }
        }
        Ok(())
    }
}

impl ConnectionLimit {
    /// Return the effective cap used by the network stack.
    pub const fn cap(self) -> Option<NonZeroUsize> {
        match self {
            Self::Unlimited => None,
            Self::Limited(limit) => Some(limit),
        }
    }
}

impl TcpAcceptQueueSize {
    /// Size used when none is configured.
    ///
    /// Deeper than the 128 that `TcpListener::bind` would inherit from mio, so the queue can
    /// absorb a burst of parallel connections -- such as a reverse proxy fanning out one page
    /// load of a modern web app -- while the accept loop drains it.
    pub const DEFAULT: Self = Self(NonZeroU32::new(1024).unwrap());

    /// Largest accepted value; `listen(2)` takes a signed `int`.
    pub const MAX: u32 = i32::MAX as u32;

    /// Return the requested size.
    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

impl MultiTenantConfig {
    /// Whether every operator setting uses its built-in default.
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }
}

impl ResolvedNetworkConfig {
    /// Creates a runtime configuration from its declarative configuration and
    /// fully resolved outbound proxy.
    #[doc(hidden)]
    pub fn new(config: NetworkConfig, outbound_proxy: Option<ResolvedOutboundProxy>) -> Self {
        Self {
            config,
            outbound_proxy,
        }
    }

    /// Returns the declarative configuration with resolved injection values applied.
    #[doc(hidden)]
    pub fn config(&self) -> &NetworkConfig {
        &self.config
    }

    /// Returns mutable access for applying host-runtime configuration floors.
    #[cfg(feature = "engine")]
    pub(crate) fn config_mut(&mut self) -> &mut NetworkConfig {
        &mut self.config
    }

    /// Returns the fully resolved outbound proxy used by the network runtime.
    #[cfg(feature = "engine")]
    pub(crate) fn outbound_proxy(&self) -> Option<&ResolvedOutboundProxy> {
        self.outbound_proxy.as_ref()
    }

    /// Clears both the declarative and resolved outbound proxy state.
    #[cfg(feature = "engine")]
    pub(crate) fn clear_outbound_proxy(&mut self) {
        self.config.outbound_proxy = None;
        self.outbound_proxy = None;
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl fmt::Display for HostnamePattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_suffix {
            f.write_str("*.")?;
        }
        f.write_str(&self.name)
    }
}

impl From<usize> for ConnectionLimit {
    fn from(value: usize) -> Self {
        match NonZeroUsize::new(value) {
            Some(limit) => Self::Limited(limit),
            None => Self::Unlimited,
        }
    }
}

impl From<ConnectionLimit> for usize {
    fn from(value: ConnectionLimit) -> Self {
        value.cap().map_or(0, NonZeroUsize::get)
    }
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interface: InterfaceOverrides::default(),
            ports: Vec::new(),
            policy: NetworkPolicy::default(),
            dns: DnsConfig::default(),
            tls: TlsConfig::default(),
            strict: true,
            secrets: SecretsConfig::default(),
            max_tcp_connections: None,
            max_udp_connections: None,
            tcp_accept_queue_size: None,
            tcp_nagle: None,
            max_inbound_tcp_connections: None,
            rate_limiter: None,
            nat64_prefixes: default_nat64_prefixes(),
            trust_host_cas: false,
            http: HttpConfig::default(),
            outbound_proxy: None,
        }
    }
}

impl Default for TcpAcceptQueueSize {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl TryFrom<u32> for TcpAcceptQueueSize {
    type Error = InvalidTcpAcceptQueueSize;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match NonZeroU32::new(value) {
            Some(size) if value <= Self::MAX => Ok(Self(size)),
            _ => Err(InvalidTcpAcceptQueueSize { value }),
        }
    }
}

impl From<TcpAcceptQueueSize> for u32 {
    fn from(size: TcpAcceptQueueSize) -> Self {
        size.get()
    }
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            rebind_protection: true,
            nameservers: Vec::new(),
            query_timeout_ms: default_query_timeout_ms(),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Whether `name` is `zone` or a name below it, aligned to labels.
fn is_within(name: &str, zone: &str) -> bool {
    name.strip_suffix(zone)
        .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
}

fn default_true() -> bool {
    true
}

fn default_host_bind() -> IpAddr {
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

fn default_query_timeout_ms() -> u64 {
    5000
}

fn default_nat64_prefixes() -> Vec<Ipv6Network> {
    vec![
        WELL_KNOWN_NAT64_PREFIX
            .parse()
            .expect("well-known NAT64 prefix must be valid"),
    ]
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::{InterfaceOverrides, NetworkConfig, PortProtocol};
    use crate::config::NetworkBuilder;
    use crate::dns::Nameserver;
    use crate::policy::{Destination, DestinationGroup, NetworkPolicy, PortRange, Protocol, Rule};
    use crate::proxy::OutboundProxy;

    #[test]
    fn blocked_https_hosts_follow_strict_mode_interception_and_rule_order() {
        let domain = |name: &str| Rule::allow_egress(Destination::Domain(name.parse().unwrap()));
        let on_port = |mut rule: Rule, port: u16| {
            rule.protocols = vec![Protocol::Tcp];
            rule.ports = vec![PortRange::single(port)];
            rule
        };
        let address = Rule::allow_egress(Destination::Cidr("192.0.2.1/32".parse().unwrap()));
        let suffix = Rule::allow_egress(Destination::DomainSuffix("corp.example".parse().unwrap()));
        let config = |rules: Vec<Rule>| NetworkConfig {
            policy: NetworkPolicy {
                rules,
                ..NetworkPolicy::none()
            },
            ..Default::default()
        };

        for (rules, expected) in [
            (vec![], vec![]),
            (
                vec![
                    Rule::allow_dns(),
                    on_port(domain("a.example"), 443),
                    domain("a.example"),
                    suffix.clone(),
                ],
                vec!["a.example", "*.corp.example"],
            ),
            (vec![on_port(domain("a.example"), 80)], vec![]),
            (
                vec![Rule::deny_egress(Destination::Domain(
                    "a.example".parse().unwrap(),
                ))],
                vec![],
            ),
            (
                vec![Rule::allow_ingress(Destination::Domain(
                    "a.example".parse().unwrap(),
                ))],
                vec![],
            ),
            (vec![address.clone(), domain("a.example")], vec![]),
            (vec![domain("a.example"), address], vec!["a.example"]),
            (
                vec![
                    Rule::deny_egress(Destination::Group(DestinationGroup::Private)),
                    domain("a.example"),
                ],
                vec!["a.example"],
            ),
            (
                vec![Rule::deny_egress(Destination::Any), domain("a.example")],
                vec![],
            ),
        ] {
            assert_eq!(
                config(rules.clone()).hosts_with_blocked_https(),
                expected,
                "{rules:?}"
            );
        }

        let blocked = config(vec![domain("a.example")]);
        let mut intercepted = blocked.clone();
        intercepted.tls.enabled = true;
        assert!(intercepted.hosts_with_blocked_https().is_empty());
        intercepted.tls.intercepted_ports = vec![8443];
        assert_eq!(intercepted.hosts_with_blocked_https(), ["a.example"]);

        for (rule, bypass, expected) in [
            (domain("a.example"), "A.example.", vec!["a.example"]),
            (domain("a.example"), "*.example", vec!["a.example"]),
            (domain("a.example"), "*.a.example", vec!["a.example"]),
            (domain("a.example"), "b.example", vec![]),
            (domain("a.example"), "example", vec![]),
            (suffix.clone(), "*.example", vec!["*.corp.example"]),
            (suffix.clone(), "*.corp.example", vec!["*.corp.example"]),
            (
                suffix.clone(),
                "wiki.corp.example",
                vec!["wiki.corp.example"],
            ),
            (
                suffix.clone(),
                "*.dev.corp.example",
                vec!["*.dev.corp.example"],
            ),
            (suffix, "*.evilcorp.example", vec![]),
        ] {
            let mut bypassed = config(vec![rule]);
            bypassed.tls.enabled = true;
            bypassed.tls.bypass = vec![bypass.into()];
            assert_eq!(bypassed.hosts_with_blocked_https(), expected, "{bypass}");
        }

        let deny = |destination| Rule::deny_egress(destination);
        let corp = Destination::DomainSuffix("corp.example".parse().unwrap());
        let wiki = Destination::Domain("wiki.corp.example".parse().unwrap());
        let allow_corp = Rule::allow_egress(corp.clone());
        for (rules, bypass, expected) in [
            (
                vec![deny(wiki.clone()), allow_corp.clone()],
                Some("wiki.corp.example"),
                vec![],
            ),
            (
                vec![deny(wiki.clone()), allow_corp.clone()],
                Some("*.corp.example"),
                vec!["*.corp.example"],
            ),
            (
                vec![allow_corp.clone(), deny(wiki.clone())],
                Some("wiki.corp.example"),
                vec!["wiki.corp.example"],
            ),
            (
                vec![on_port(deny(wiki.clone()), 80), allow_corp],
                Some("wiki.corp.example"),
                vec!["wiki.corp.example"],
            ),
            (
                vec![deny(corp), Rule::allow_egress(wiki.clone())],
                None,
                vec![],
            ),
            (
                vec![deny(wiki.clone()), Rule::allow_egress(wiki)],
                None,
                vec![],
            ),
        ] {
            let mut config = config(rules.clone());
            config.tls.enabled = bypass.is_some();
            config.tls.bypass = bypass.into_iter().map(String::from).collect();
            assert_eq!(config.hosts_with_blocked_https(), expected, "{rules:?}");
        }

        for relaxed in [
            NetworkConfig {
                strict: false,
                ..blocked.clone()
            },
            NetworkConfig {
                enabled: false,
                ..blocked
            },
        ] {
            assert!(relaxed.hosts_with_blocked_https().is_empty());
        }
        assert!(
            NetworkConfig::default()
                .hosts_with_blocked_https()
                .is_empty()
        );
    }

    #[test]
    fn strict_defaults_and_explicit_opt_out_survive_wire_round_trips() {
        assert!(NetworkConfig::default().strict);
        assert!(NetworkBuilder::new().build().unwrap().strict);
        for value in [
            serde_json::json!({}),
            serde_json::json!({"strict": true}),
            serde_json::json!({"strict": false}),
        ] {
            let expected = value
                .get("strict")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true);
            let config: NetworkConfig = serde_json::from_value(value.clone()).unwrap();
            let domain: microsandbox_types::NetworkSpec =
                serde_json::from_value(value.clone()).unwrap();
            let cloud: microsandbox_types::CloudNetworkSpec =
                serde_json::from_value(value).unwrap();
            assert_eq!(config.strict, expected);
            assert_eq!(domain.strict, expected);
            assert_eq!(cloud.strict, expected);
            let round_trip: NetworkConfig =
                serde_json::from_value(serde_json::to_value(config).unwrap()).unwrap();
            assert_eq!(round_trip.strict, expected);
        }
    }

    /// The engine's `policy`/`dns`/`interface` subdocuments must remain
    /// serde-compatible with the wire twins in `microsandbox_types` that the
    /// cloud `NetworkSpec` now carries concretely (replacing `Option<Value>`).
    /// This guards against drift between the two representations.
    #[test]
    fn engine_network_subdocs_round_trip_through_wire_types() {
        let mut config = NetworkConfig::default();
        // Exercise the tricky leaves: a domain rule (validated `DomainName`), a
        // CIDR rule (`IpNetwork`), group rules, parsed nameservers, and the
        // interface IP/MAC/pool.
        let mut policy = NetworkPolicy::default()
            .allow_domain("example.com")
            .expect("valid domain")
            .allow_domain_suffix("staging.example.com")
            .expect("valid suffix");
        policy.rules.push(Rule::allow_egress(Destination::Cidr(
            "151.101.0.0/16".parse().unwrap(),
        )));
        config.policy = policy;
        config.dns.nameservers = vec![
            "1.1.1.1:53".parse::<Nameserver>().unwrap(),
            "dns.google".parse::<Nameserver>().unwrap(),
        ];
        config.interface.ipv4_address = Some("172.16.0.2".parse().unwrap());
        config.interface.ipv4_pool = Some("172.16.0.0/12".parse().unwrap());
        config.interface.mac = Some([0x02, 0, 0, 0, 0, 0x01]);
        config.strict = true;

        // The engine's real serialization of each subdocument.
        let policy_json = serde_json::to_value(&config.policy).unwrap();
        let dns_json = serde_json::to_value(&config.dns).unwrap();
        let iface_json = serde_json::to_value(&config.interface).unwrap();

        // It must deserialize into the wire types and re-serialize losslessly
        // (policy/dns serialize every field on both sides, so compare raw JSON).
        let wire_policy: microsandbox_types::NetworkPolicy =
            serde_json::from_value(policy_json.clone()).unwrap();
        let wire_dns: microsandbox_types::DnsConfig =
            serde_json::from_value(dns_json.clone()).unwrap();
        assert_eq!(policy_json, serde_json::to_value(&wire_policy).unwrap());
        assert_eq!(dns_json, serde_json::to_value(&wire_dns).unwrap());

        // `InterfaceOverrides` skips `None` fields on the wire side, so prove
        // losslessness by round-tripping back into the engine type.
        let wire_iface: microsandbox_types::InterfaceOverrides =
            serde_json::from_value(iface_json.clone()).unwrap();
        let back: InterfaceOverrides =
            serde_json::from_value(serde_json::to_value(&wire_iface).unwrap()).unwrap();
        assert_eq!(iface_json, serde_json::to_value(&back).unwrap());
        let wire_config: microsandbox_types::NetworkSpec =
            serde_json::from_value(serde_json::to_value(&config).unwrap()).unwrap();
        assert!(wire_config.strict);

        // Snake_case is the canonical serialized form.
        assert_eq!(
            serde_json::to_string(&Destination::DomainSuffix(
                "staging.example.com".parse().unwrap()
            ))
            .unwrap(),
            r#"{"domain_suffix":"staging.example.com"}"#
        );
        let legacy: microsandbox_types::Destination =
            serde_json::from_str(r#"{"domain_suffix":"old.example.com"}"#).unwrap();
        assert!(matches!(
            legacy,
            microsandbox_types::Destination::DomainSuffix(_)
        ));
        let legacy_group: microsandbox_types::DestinationGroup =
            serde_json::from_str(r#""link_local""#).unwrap();
        assert_eq!(
            legacy_group,
            microsandbox_types::DestinationGroup::LinkLocal
        );
    }

    #[test]
    fn http_config_uses_nested_wire_contract() {
        let defaults = NetworkConfig::default();
        assert!(defaults.http.deny_response);
        assert_eq!(
            defaults.http.deny_response_format,
            microsandbox_types::HttpDenyResponseFormat::Json
        );
        let wire = serde_json::to_value(&defaults).unwrap();
        let restored: NetworkConfig = serde_json::from_value(wire).unwrap();
        assert!(restored.http.deny_response);
        assert_eq!(
            restored.http.deny_response_format,
            microsandbox_types::HttpDenyResponseFormat::Json
        );
        for (raw, enabled, format) in [
            (
                r#"{}"#,
                true,
                microsandbox_types::HttpDenyResponseFormat::Json,
            ),
            (
                r#"{"http":{}}"#,
                true,
                microsandbox_types::HttpDenyResponseFormat::Json,
            ),
            (
                r#"{"http":{"deny_response":false}}"#,
                false,
                microsandbox_types::HttpDenyResponseFormat::Json,
            ),
            (
                r#"{"http":{"deny_response_format":"text"}}"#,
                true,
                microsandbox_types::HttpDenyResponseFormat::Text,
            ),
        ] {
            let config: NetworkConfig = serde_json::from_str(raw).unwrap();
            let spec: microsandbox_types::NetworkSpec = serde_json::from_str(raw).unwrap();
            for http in [config.http, spec.http] {
                assert_eq!(http.deny_response, enabled, "{raw}");
                assert_eq!(http.deny_response_format, format, "{raw}");
            }
        }
        for (raw, expected) in [
            (r#"{}"#, None),
            (r#"{"http":{}}"#, None),
            (r#"{"http":{"network_deny_message":null}}"#, None),
            (r#"{"http":{"network_deny_message":""}}"#, Some("")),
            (
                r#"{"http":{"network_deny_message":"blocked {host}"}}"#,
                Some("blocked {host}"),
            ),
        ] {
            let mut input: serde_json::Value = serde_json::from_str(raw).unwrap();
            input["http"]["secret_deny_message"] = serde_json::json!("Check secret access.");
            let config: NetworkConfig = serde_json::from_value(input).unwrap();
            assert_eq!(config.http.network_deny_message.as_deref(), expected);
            assert_eq!(
                config.http.secret_deny_message.as_deref(),
                Some("Check secret access.")
            );
            assert!(config.http.deny_response);
            let wire = serde_json::to_value(&config).unwrap();
            assert!(wire.get("http_deny_message").is_none());
            assert_eq!(
                wire["http"].get("network_deny_message"),
                expected.map(serde_json::Value::from).as_ref()
            );
            let spec: microsandbox_types::NetworkSpec = serde_json::from_value(wire).unwrap();
            assert_eq!(spec.http.network_deny_message.as_deref(), expected);
            let restored: NetworkConfig =
                serde_json::from_value(serde_json::to_value(spec).unwrap()).unwrap();
            assert_eq!(restored.http.network_deny_message.as_deref(), expected);
            assert_eq!(
                restored.http.secret_deny_message.as_deref(),
                Some("Check secret access.")
            );
        }
    }

    /// `outbound_proxy` round-trips whole-config through the wire type the
    /// same way `network_config_from_spec`/`network_spec_from_config`
    /// (`sdk/rust/lib/sandbox/config.rs`) do in production: a full
    /// `NetworkConfig` -> JSON -> `NetworkSpec` -> JSON -> `NetworkConfig`
    /// hop, not just the field in isolation.
    #[test]
    fn outbound_proxy_round_trips_through_wire_network_spec() {
        let config = NetworkConfig {
            outbound_proxy: Some(OutboundProxy::Socks5 {
                address: "127.0.0.1:1080".parse().unwrap(),
                credentials: None,
            }),
            ..NetworkConfig::default()
        };

        let config_json = serde_json::to_value(&config).unwrap();
        let wire: microsandbox_types::NetworkSpec =
            serde_json::from_value(config_json.clone()).unwrap();
        let wire_proxy = wire.outbound_proxy.as_ref().unwrap();
        assert_eq!(
            wire_proxy,
            &microsandbox_types::OutboundProxy::Socks5 {
                address: "127.0.0.1:1080".to_string(),
                credentials: None,
            }
        );
        assert_eq!(
            serde_json::to_value(wire_proxy).unwrap(),
            serde_json::json!({
                "protocol": "socks5",
                "address": "127.0.0.1:1080",
            })
        );

        let round_tripped: NetworkConfig =
            serde_json::from_value(serde_json::to_value(&wire).unwrap()).unwrap();
        assert_eq!(round_tripped.outbound_proxy, config.outbound_proxy);
    }

    #[test]
    fn http_connect_credentials_round_trip_through_wire_network_spec() {
        use crate::proxy::{OutboundProxyBuilder, OutboundProxyConfig};

        let config = NetworkConfig {
            outbound_proxy: Some(
                OutboundProxyBuilder::new()
                    .http_connect("127.0.0.1:3128")
                    .credentials(
                        "sandbox",
                        microsandbox_types::SecretSource::env("HTTP_CONNECT_PASSWORD"),
                    )
                    .build()
                    .unwrap(),
            ),
            ..NetworkConfig::default()
        };

        let wire: microsandbox_types::NetworkSpec =
            serde_json::from_value(serde_json::to_value(&config).unwrap()).unwrap();
        assert_eq!(
            wire.outbound_proxy,
            Some(microsandbox_types::OutboundProxy::HttpConnect {
                address: "127.0.0.1:3128".to_string(),
                credentials: Some(microsandbox_types::HttpConnectCredentials {
                    username: "sandbox".to_string(),
                    password: microsandbox_types::SecretSource::env("HTTP_CONNECT_PASSWORD"),
                }),
            })
        );

        let round_tripped: NetworkConfig =
            serde_json::from_value(serde_json::to_value(&wire).unwrap()).unwrap();
        assert_eq!(round_tripped.outbound_proxy, config.outbound_proxy);
    }

    #[test]
    fn socks4_proxy_user_id_round_trips_through_wire_network_spec() {
        let config = NetworkConfig {
            outbound_proxy: Some(OutboundProxy::Socks4 {
                address: "127.0.0.1:1080".parse().unwrap(),
                user_id: Some("sandbox".to_string()),
            }),
            ..NetworkConfig::default()
        };

        let wire: microsandbox_types::NetworkSpec =
            serde_json::from_value(serde_json::to_value(&config).unwrap()).unwrap();
        assert_eq!(
            wire.outbound_proxy,
            Some(microsandbox_types::OutboundProxy::Socks4 {
                address: "127.0.0.1:1080".to_string(),
                user_id: Some("sandbox".to_string()),
            })
        );
        assert_eq!(
            serde_json::to_value(wire.outbound_proxy.as_ref().unwrap()).unwrap(),
            serde_json::json!({
                "protocol": "socks4",
                "address": "127.0.0.1:1080",
                "user_id": "sandbox",
            })
        );

        let round_tripped: NetworkConfig =
            serde_json::from_value(serde_json::to_value(&wire).unwrap()).unwrap();
        assert_eq!(round_tripped.outbound_proxy, config.outbound_proxy);
    }

    #[test]
    fn outbound_proxy_omitted_when_unset() {
        let config = NetworkConfig::default();
        let wire: microsandbox_types::NetworkSpec =
            serde_json::from_value(serde_json::to_value(&config).unwrap()).unwrap();
        assert_eq!(wire.outbound_proxy, None);
        assert!(
            !serde_json::to_value(&wire)
                .unwrap()
                .as_object()
                .unwrap()
                .contains_key("outbound_proxy"),
            "skip_serializing_if should omit an unset outbound_proxy from the wire form"
        );
    }

    /// A config persisted before rate limiters existed must keep
    /// deserializing, defaulting both directions to unlimited.
    #[test]
    fn config_without_rate_limiter_fields_stays_unlimited() {
        let config: NetworkConfig = serde_json::from_value(serde_json::json!({})).unwrap();
        assert!(config.rate_limiter.is_none());
    }

    #[test]
    fn rate_limiters_survive_the_wire_spec_round_trip() {
        use microsandbox_types::{NetworkRateLimiterConfig, RateLimiterConfig, TokenBucketConfig};

        let config = NetworkConfig {
            rate_limiter: Some(NetworkRateLimiterConfig {
                egress: Some(RateLimiterConfig {
                    bandwidth: Some(TokenBucketConfig {
                        size: 1024 * 1024,
                        refill_time_ms: 1000,
                        one_time_burst: 512 * 1024,
                    }),
                    ops: None,
                }),
                ingress: Some(RateLimiterConfig {
                    bandwidth: None,
                    ops: Some(TokenBucketConfig {
                        size: 1000,
                        refill_time_ms: 1000,
                        one_time_burst: 0,
                    }),
                }),
            }),
            ..NetworkConfig::default()
        };

        let spec: microsandbox_types::NetworkSpec =
            serde_json::from_value(serde_json::to_value(&config).unwrap()).unwrap();
        assert_eq!(spec.rate_limiter, config.rate_limiter);

        let back: NetworkConfig =
            serde_json::from_value(serde_json::to_value(&spec).unwrap()).unwrap();
        assert_eq!(back.rate_limiter, config.rate_limiter);
    }

    #[test]
    fn port_protocol_serializes_lowercase_and_accepts_legacy_case() {
        assert_eq!(
            serde_json::to_string(&PortProtocol::Tcp).unwrap(),
            "\"tcp\""
        );
        assert_eq!(
            serde_json::to_string(&PortProtocol::Udp).unwrap(),
            "\"udp\""
        );
        assert_eq!(
            serde_json::from_str::<PortProtocol>("\"Tcp\"").unwrap(),
            PortProtocol::Tcp
        );
        assert_eq!(
            serde_json::from_str::<PortProtocol>("\"Udp\"").unwrap(),
            PortProtocol::Udp
        );
    }
}

#[cfg(test)]
mod connection_limit_tests {
    use super::*;

    #[test]
    fn published_tcp_limits_preserve_intent_through_saved_spec() {
        for cap in [None, Some(0), Some(4096)] {
            let wire = serde_json::json!({"max_inbound_tcp_connections": cap});
            let config: NetworkConfig = serde_json::from_value(wire).unwrap();
            let spec: microsandbox_types::NetworkSpec =
                serde_json::from_value(serde_json::to_value(&config).unwrap()).unwrap();
            assert_eq!(spec.max_inbound_tcp_connections, cap);
            let back: NetworkConfig =
                serde_json::from_value(serde_json::to_value(spec).unwrap()).unwrap();
            assert_eq!(
                back.max_inbound_tcp_connections,
                cap.map(ConnectionLimit::from)
            );
        }

        let omitted = serde_json::to_value(NetworkConfig::default()).unwrap();
        assert!(omitted.get("max_inbound_tcp_connections").is_none());
    }

    #[test]
    fn wire_connection_limits_preserve_default_and_unlimited_through_spec() {
        for requested in [None, Some(0), Some(64), Some(4096)] {
            let config: NetworkConfig =
                serde_json::from_value(serde_json::json!({"max_connections": requested})).unwrap();
            assert_eq!(
                config.max_tcp_connections,
                requested.map(ConnectionLimit::from)
            );
            let spec: microsandbox_types::NetworkSpec =
                serde_json::from_value(serde_json::to_value(&config).unwrap()).unwrap();
            assert_eq!(spec.max_tcp_connections, requested);
            let back: NetworkConfig =
                serde_json::from_value(serde_json::to_value(spec).unwrap()).unwrap();
            assert_eq!(back.max_tcp_connections, config.max_tcp_connections);
        }
    }

    #[test]
    fn wire_udp_connection_limits_preserve_default_and_unlimited_through_spec() {
        for requested in [None, Some(0), Some(64), Some(4096)] {
            let config: NetworkConfig =
                serde_json::from_value(serde_json::json!({"max_udp_connections": requested}))
                    .unwrap();
            assert_eq!(
                config.max_udp_connections,
                requested.map(ConnectionLimit::from)
            );
            let spec: microsandbox_types::NetworkSpec =
                serde_json::from_value(serde_json::to_value(&config).unwrap()).unwrap();
            assert_eq!(spec.max_udp_connections, requested);
            let back: NetworkConfig =
                serde_json::from_value(serde_json::to_value(spec).unwrap()).unwrap();
            assert_eq!(back.max_udp_connections, config.max_udp_connections);
        }
    }

    #[test]
    fn accept_queue_size_accepts_exactly_the_positive_c_int_range() {
        for value in [1, 128, 1024, TcpAcceptQueueSize::MAX] {
            assert_eq!(TcpAcceptQueueSize::try_from(value).unwrap().get(), value);
        }
        for value in [0, TcpAcceptQueueSize::MAX + 1, u32::MAX] {
            assert_eq!(
                TcpAcceptQueueSize::try_from(value),
                Err(InvalidTcpAcceptQueueSize { value })
            );
        }
        assert_eq!(TcpAcceptQueueSize::default(), TcpAcceptQueueSize::DEFAULT);
        assert_eq!(TcpAcceptQueueSize::DEFAULT.get(), 1024);
    }

    #[test]
    fn wire_tcp_accept_queue_size_is_omitted_when_unset_and_validated_when_set() {
        // Unset must not reach the wire at all: older runtimes then see the payload they know.
        let unset = serde_json::to_value(NetworkConfig::default()).unwrap();
        assert!(unset.get("tcp_accept_queue_size").is_none());
        let spec: microsandbox_types::NetworkSpec = serde_json::from_value(unset).unwrap();
        assert_eq!(spec.tcp_accept_queue_size, None);
        assert!(
            serde_json::to_value(&spec)
                .unwrap()
                .get("tcp_accept_queue_size")
                .is_none()
        );

        let config: NetworkConfig =
            serde_json::from_value(serde_json::json!({"tcp_accept_queue_size": 4096})).unwrap();
        assert_eq!(
            config.tcp_accept_queue_size.map(TcpAcceptQueueSize::get),
            Some(4096)
        );
        let spec: microsandbox_types::NetworkSpec =
            serde_json::from_value(serde_json::to_value(&config).unwrap()).unwrap();
        assert_eq!(spec.tcp_accept_queue_size, Some(4096));
        let back: NetworkConfig =
            serde_json::from_value(serde_json::to_value(spec).unwrap()).unwrap();
        assert_eq!(back.tcp_accept_queue_size, config.tcp_accept_queue_size);

        // The wire type is a plain integer, so the engine type is what refuses a bad value.
        for invalid in [0, TcpAcceptQueueSize::MAX + 1] {
            let wire = serde_json::json!({"tcp_accept_queue_size": invalid});
            let spec: microsandbox_types::NetworkSpec =
                serde_json::from_value(wire.clone()).unwrap();
            assert_eq!(spec.tcp_accept_queue_size, Some(invalid));
            let error = serde_json::from_value::<NetworkConfig>(wire).unwrap_err();
            assert!(
                error.to_string().contains("TCP accept queue size"),
                "{invalid}: {error}"
            );
        }
    }

    #[test]
    fn tcp_aliases_are_exclusive_and_udp_is_independent() {
        for key in ["max_connections", "max_tcp_connections"] {
            for value in [0, 64] {
                let config: NetworkConfig = serde_json::from_value(serde_json::json!({
                    key: value, "max_udp_connections": 7
                }))
                .unwrap();
                assert_eq!(
                    config.max_tcp_connections,
                    Some(ConnectionLimit::from(value))
                );
                assert_eq!(config.max_udp_connections, Some(ConnectionLimit::from(7)));
                let serialized = serde_json::to_value(&config).unwrap();
                assert_eq!(serialized["max_connections"], value);
                assert!(serialized.get("max_tcp_connections").is_none());
                let spec: microsandbox_types::NetworkSpec =
                    serde_json::from_value(serialized).unwrap();
                assert_eq!(spec.max_tcp_connections, Some(value));
            }
        }
        for value in [serde_json::json!(0), serde_json::Value::Null] {
            let duplicate =
                serde_json::json!({"max_connections": value, "max_tcp_connections": 64});
            assert!(serde_json::from_value::<NetworkConfig>(duplicate.clone()).is_err());
            assert!(serde_json::from_value::<microsandbox_types::NetworkSpec>(duplicate).is_err());
        }
    }

    #[test]
    fn older_readers_retain_persisted_tcp_caps() {
        // The relevant field from the pre-rename NetworkSpec/NetworkConfig schema.
        // Older serde readers ignore unknown fields, making a changed key unsafe.
        #[derive(serde::Deserialize)]
        struct LegacyNetworkConfig {
            max_connections: Option<usize>,
        }
        for limit in [0, 7, 1024] {
            let config = NetworkConfig {
                max_tcp_connections: Some(ConnectionLimit::from(limit)),
                max_udp_connections: Some(ConnectionLimit::from(9)),
                ..Default::default()
            };
            let wire = serde_json::to_value(&config).unwrap();
            let legacy: LegacyNetworkConfig = serde_json::from_value(wire.clone()).unwrap();
            assert_eq!(legacy.max_connections, Some(limit));
            let spec: microsandbox_types::NetworkSpec = serde_json::from_value(wire).unwrap();
            let legacy: LegacyNetworkConfig =
                serde_json::from_value(serde_json::to_value(spec).unwrap()).unwrap();
            assert_eq!(legacy.max_connections, Some(limit));
        }
    }

    #[test]
    fn wire_limits_normalize_zero_and_preserve_positive_caps() {
        for value in [
            serde_json::json!({}),
            serde_json::json!({"max_connections": null}),
        ] {
            let config: NetworkConfig = serde_json::from_value(value).unwrap();
            assert_eq!(config.max_tcp_connections, None);
        }

        let config: NetworkConfig =
            serde_json::from_value(serde_json::json!({"max_connections": 64})).unwrap();
        assert_eq!(
            config.max_tcp_connections,
            Some(ConnectionLimit::Limited(NonZeroUsize::new(64).unwrap()))
        );
        assert_eq!(serde_json::to_value(config).unwrap()["max_connections"], 64);

        for value in [serde_json::json!(-1), serde_json::json!("unlimited")] {
            assert!(
                serde_json::from_value::<NetworkConfig>(
                    serde_json::json!({"max_connections": value})
                )
                .is_err()
            );
        }
    }

    #[test]
    fn tcp_nagle_is_omitted_when_unset_and_round_trips_when_set() {
        let default = NetworkConfig::default();
        assert_eq!(default.tcp_nagle, None);
        assert!(
            serde_json::to_value(&default)
                .unwrap()
                .get("tcp_nagle")
                .is_none()
        );

        for value in [false, true] {
            let config = NetworkConfig {
                tcp_nagle: Some(value),
                ..Default::default()
            };
            let wire = serde_json::to_value(&config).unwrap();
            assert_eq!(wire["tcp_nagle"], serde_json::json!(value));
            let decoded: NetworkConfig = serde_json::from_value(wire).unwrap();
            assert_eq!(decoded.tcp_nagle, Some(value));
        }
    }
}
