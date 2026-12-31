//! `SmoltcpNetwork` — orchestration type that ties [`crate::config::NetworkConfig`] to the
//! smoltcp engine.
//!
//! This is the networking analog to `PassthroughFs`/`MemFs` on the filesystem side — the single
//! type the runtime creates from config, wires into the VM builder, and starts
//! the networking stack.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use if_addrs::{IfAddr, get_if_addrs};
use ipnetwork::{Ipv4Network, Ipv6Network};
use microsandbox_protocol::bootstrap::{
    BootstrapEnvVar, BootstrapIpv4, BootstrapIpv6, BootstrapNetwork,
};
use microsandbox_protocol::{ENV_HOST_ALIAS, ENV_NET, ENV_NET_IPV4, ENV_NET_IPV6};
use microsandbox_types::{
    DeploymentProfile, MAX_DNS_EXPIRY_GRACE_SECS, NetworkRateLimitDirection, RateLimitConfigError,
    RateLimiterConfig,
};
use msb_krun::backends::net::NetBackend;

use crate::config::{ConnectionLimit, IpFamilies, MultiTenantConfig, ResolvedNetworkConfig};
use crate::dns::Nameserver;
use crate::engine::policy_event::PolicyEventPublisher;
use crate::engine::tls::state::{TlsState, TlsStateError};
use crate::netstack::{
    backend::SmoltcpBackend,
    poll::{self, GatewayIps, PollLoopConfig},
    shared::{DEFAULT_QUEUE_CAPACITY, SharedState},
};
use crate::policy::{NetworkPolicy, NetworkProfile};
use crate::ports::{BoundPublishedPorts, PublishedPortBindError};
use crate::secrets::handle::SecretsHandle;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Default TCP cap for multi-tenant deployments; explicit settings override it.
const DEFAULT_MULTI_TENANT_MAX_TCP_CONNECTIONS: NonZeroUsize = NonZeroUsize::new(1024).unwrap();

/// Default UDP cap for multi-tenant deployments; explicit settings override it.
const DEFAULT_MULTI_TENANT_MAX_UDP_CONNECTIONS: NonZeroUsize = NonZeroUsize::new(1024).unwrap();

/// Public resolvers used by multi-tenant deployments unless the operator
/// overrides them. Multi-tenant sandboxes never use the host's own resolvers,
/// which may answer for private infrastructure names.
const DEFAULT_MULTI_TENANT_NAMESERVERS: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)),
];

/// Port used for multi-tenant upstream resolvers.
const MULTI_TENANT_DNS_PORT: u16 = 53;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// The networking engine. Created from [`crate::config::NetworkConfig`] by the runtime.
///
/// Owns the smoltcp poll thread and provides:
/// - [`take_backend()`](Self::take_backend) — the `NetBackend` for `VmBuilder::net()`
/// - [`guest_bootstrap_network()`](Self::guest_bootstrap_network) — typed guest network setup
/// - [`ca_cert_pem()`](Self::ca_cert_pem) — CA certificate for TLS interception
pub struct SmoltcpNetwork {
    config: ResolvedNetworkConfig,
    /// Host-owned policy floor derived from the deployment profile and
    /// enforced in addition to the sandbox's configured network policy.
    platform_policy: Option<NetworkPolicy>,
    shared: Arc<SharedState>,
    backend: Option<SmoltcpBackend>,
    poll_handle: Option<JoinHandle<()>>,
    activation_gate: Option<Arc<NetworkActivationGate>>,

    // Resolved from config + slot.
    guest_mac: [u8; 6],
    gateway_mac: [u8; 6],
    mtu: u16,
    // IPv4 / IPv6 are `Some` when active for this sandbox: the user supplied
    // an explicit address, the host has a route, or published ports need that family.
    guest_ipv4: Option<Ipv4Addr>,
    gateway_ipv4: Option<Ipv4Addr>,
    guest_ipv6: Option<Ipv6Addr>,
    gateway_ipv6: Option<Ipv6Addr>,

    // TLS state (if enabled). Created in new(), used for ca_cert_pem().
    tls_state: Option<Arc<TlsState>>,

    // Live-swappable secrets view shared with the poll loop and TLS state.
    secrets: SecretsHandle,
}

#[derive(Clone, Default)]
struct HostRoutes {
    ipv4: bool,
    ipv6: bool,
    host_ipv4: Vec<Ipv4Addr>,
    host_ipv4_networks: Vec<Ipv4Network>,
    host_ipv6: Vec<Ipv6Addr>,
    host_ipv6_networks: Vec<Ipv6Network>,
}

/// Errors that prevent the smoltcp network from being created safely.
#[derive(Debug, thiserror::Error)]
pub enum NetworkInitError {
    /// A checkpoint supplied an unusable virtual gateway Ethernet address.
    #[error("captured gateway MAC must be a nonzero unicast address distinct from the guest")]
    InvalidGatewayMac,
    /// The configured IPv4 pool cannot provide a `/30` for this slot.
    #[error("IPv4 pool {pool} cannot assign network slot {slot}")]
    Ipv4PoolCapacity {
        /// Configured IPv4 pool.
        pool: Ipv4Network,
        /// Requested sandbox slot.
        slot: u16,
    },

    /// The configured IPv6 pool cannot provide a `/64` for this slot.
    #[error("IPv6 pool {pool} cannot assign network slot {slot}")]
    Ipv6PoolCapacity {
        /// Configured IPv6 pool.
        pool: Ipv6Network,
        /// Requested sandbox slot.
        slot: u16,
    },

    /// The configured SNI revalidation grace period exceeds the supported maximum.
    #[error("invalid DNS revalidation grace period {secs}s: must be at most 3600 seconds")]
    InvalidDnsExpiryGrace {
        /// Requested grace period in seconds.
        secs: u64,
    },

    /// A configured NAT64 prefix is not an IPv6 `/96` network.
    #[error("invalid NAT64 prefix `{raw}`: prefix must be IPv6 /96")]
    InvalidNat64Prefix {
        /// Invalid raw prefix.
        raw: String,
    },

    /// TLS interception state failed to initialize.
    #[error("TLS initialization failed: {0}")]
    Tls(#[from] TlsStateError),

    /// A stored rate limiter configuration failed validation.
    #[error("invalid {direction} rate limiter: {source}")]
    InvalidRateLimit {
        /// Which limiter is invalid: `egress` or `ingress`.
        direction: NetworkRateLimitDirection,
        /// Underlying validation error.
        #[source]
        source: RateLimitConfigError,
    },

    /// A stored network rate limiter has neither direction configured.
    #[error("invalid network rate limiter: at least one of egress or ingress is required")]
    EmptyNetworkRateLimiter,

    /// The operator supplied an empty multi-tenant DNS resolver list.
    #[error("multi-tenant nameserver list must not be empty")]
    EmptyMultiTenantNameservers,
}

/// Handle for installing host-side termination behavior into the network stack.
#[derive(Clone)]
pub struct TerminationHandle {
    shared: Arc<SharedState>,
}

/// Read-only view of aggregate network counters.
#[derive(Clone)]
pub struct MetricsHandle {
    shared: Arc<SharedState>,
}

/// One-shot handle that permits a deferred network stack to publish listeners and process traffic.
#[derive(Clone)]
pub struct NetworkActivationHandle {
    gate: Arc<NetworkActivationGate>,
}

struct NetworkActivationGate {
    state: Mutex<NetworkActivationState>,
    changed: Condvar,
}

#[derive(Default)]
struct NetworkActivationState {
    active: bool,
    reserved: Option<(BoundPublishedPorts, tokio::runtime::Handle)>,
    failure: Option<Arc<PublishedPortBindError>>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl HostRoutes {
    fn detect() -> Self {
        let IpFamilies { ipv4, ipv6 } = IpFamilies::host_routes();
        let mut routes = Self {
            ipv4,
            ipv6,
            ..Self::default()
        };
        let interfaces = match get_if_addrs() {
            Ok(interfaces) => interfaces,
            Err(_) => {
                // Interface discovery is security-sensitive. If IPv6 routing
                // exists but enumeration fails, fail closed for IPv6 policy
                // classification rather than treating every destination as
                // public.
                if routes.ipv6 {
                    routes.host_ipv6_networks.push(
                        Ipv6Network::new(Ipv6Addr::UNSPECIFIED, 0)
                            .expect("unspecified IPv6 /0 must be valid"),
                    );
                }
                return routes;
            }
        };

        for interface in interfaces {
            match interface.addr {
                IfAddr::V4(addr) => {
                    routes.host_ipv4.push(addr.ip);
                    if addr.prefixlen > 0
                        && let Ok(network) = Ipv4Network::new(addr.ip, addr.prefixlen)
                    {
                        routes.host_ipv4_networks.push(network);
                    }
                }
                IfAddr::V6(addr) => {
                    routes.host_ipv6.push(addr.ip);
                    // Most hosts advertise a /64 while cloud guests can expose
                    // a /128 address with a wider on-link route. Use the
                    // reported prefix when available and conservatively model
                    // a /64 for that cloud form.
                    let prefix_len = if addr.prefixlen == 128 {
                        64
                    } else {
                        addr.prefixlen
                    };
                    if prefix_len > 0
                        && let Ok(network) = Ipv6Network::new(addr.ip, prefix_len)
                    {
                        routes.host_ipv6_networks.push(network);
                    }
                }
            }
        }

        if routes.ipv6 && routes.host_ipv6_networks.is_empty() {
            routes.host_ipv6_networks.push(
                Ipv6Network::new(Ipv6Addr::UNSPECIFIED, 0)
                    .expect("unspecified IPv6 /0 must be valid"),
            );
        }

        routes
    }
}

impl MultiTenantConfig {
    /// Use the operator's resolver list, or the built-in public resolvers.
    fn resolve_nameservers(&self) -> Result<Vec<Nameserver>, NetworkInitError> {
        let addresses = self
            .nameservers
            .as_deref()
            .unwrap_or(&DEFAULT_MULTI_TENANT_NAMESERVERS);
        if addresses.is_empty() {
            return Err(NetworkInitError::EmptyMultiTenantNameservers);
        }

        Ok(addresses
            .iter()
            .map(|ip| Nameserver::Addr(SocketAddr::new(*ip, MULTI_TENANT_DNS_PORT)))
            .collect())
    }
}

impl SmoltcpNetwork {
    /// Gateway identity for an ordinary cold boot in the given host slot.
    pub fn default_gateway_mac(slot: u16) -> [u8; 6] {
        derive_gateway_mac(slot)
    }

    /// Preserve a captured gateway before starting this fresh network backend.
    ///
    /// Host sockets, policy, queues and port ownership remain child-owned. Only
    /// the Ethernet identity visible to captured ARP/ND caches is retained.
    /// Panics if called after the network poll thread has started.
    pub fn with_captured_gateway_mac(mut self, mac: [u8; 6]) -> Result<Self, NetworkInitError> {
        assert!(
            self.poll_handle.is_none(),
            "gateway identity must be set before network start"
        );
        if mac == [0; 6] || mac[0] & 1 != 0 || mac == self.guest_mac {
            return Err(NetworkInitError::InvalidGatewayMac);
        }
        self.gateway_mac = mac;
        Ok(self)
    }

    /// Creates the network backend from a fully resolved runtime configuration.
    ///
    /// `MultiTenant` applies platform-owned configuration floors before any
    /// sockets, resolvers, or TLS state are created. The requested tenant policy
    /// remains separate and is intersected with the platform's public-network
    /// policy by the poll loop.
    ///
    /// `multi_tenant` carries operator-owned settings. Default settings use
    /// public DNS resolvers. These settings are ignored for `SingleTenant`.
    ///
    /// # Errors
    ///
    /// Returns an error when the effective network configuration would allocate
    /// unsafe resources or TLS interception cannot initialize.
    pub fn new(
        config: ResolvedNetworkConfig,
        slot: u16,
        deployment_profile: DeploymentProfile,
        multi_tenant: &MultiTenantConfig,
    ) -> Result<Self, NetworkInitError> {
        Self::new_with_policy_events(
            config,
            slot,
            deployment_profile,
            multi_tenant,
            PolicyEventPublisher::default(),
        )
    }

    /// Construct a network with its run-scoped policy publisher installed.
    pub fn new_with_policy_events(
        config: ResolvedNetworkConfig,
        slot: u16,
        deployment_profile: DeploymentProfile,
        multi_tenant: &MultiTenantConfig,
        policy_events: PolicyEventPublisher,
    ) -> Result<Self, NetworkInitError> {
        Self::build_with_policy_events(
            config,
            slot,
            deployment_profile,
            multi_tenant,
            HostRoutes::detect(),
            policy_events,
        )
    }

    #[cfg(test)]
    fn build(
        config: ResolvedNetworkConfig,
        slot: u16,
        deployment_profile: DeploymentProfile,
        multi_tenant: &MultiTenantConfig,
        host_routes: HostRoutes,
    ) -> Result<Self, NetworkInitError> {
        Self::build_with_policy_events(
            config,
            slot,
            deployment_profile,
            multi_tenant,
            host_routes,
            PolicyEventPublisher::default(),
        )
    }

    fn build_with_policy_events(
        mut config: ResolvedNetworkConfig,
        slot: u16,
        deployment_profile: DeploymentProfile,
        multi_tenant: &MultiTenantConfig,
        host_routes: HostRoutes,
        policy_events: PolicyEventPublisher,
    ) -> Result<Self, NetworkInitError> {
        enforce_deployment_profile(&mut config, deployment_profile, multi_tenant)?;
        let platform_policy = Self::platform_policy(deployment_profile);
        let resolved_config = config;
        let config = resolved_config.config();

        let guest_mac = config
            .interface
            .mac
            .unwrap_or_else(|| derive_guest_mac(slot));
        let gateway_mac = derive_gateway_mac(slot);
        let mtu = config.interface.mtu.unwrap_or(1500);

        let guest_families = IpFamilies {
            ipv4: host_routes.ipv4,
            ipv6: host_routes.ipv6,
        }
        .for_guest(
            IpFamilies {
                ipv4: config.interface.ipv4_address.is_some(),
                ipv6: config.interface.ipv6_address.is_some(),
            },
            config
                .ports
                .iter()
                .map(|port| (port.host_bind, port.protocol)),
        );

        let guest_ipv4 = match config.interface.ipv4_address {
            Some(address) => Some(address),
            None if guest_families.ipv4 => Some(derive_guest_ipv4(
                config
                    .interface
                    .ipv4_pool
                    .unwrap_or_else(default_guest_ipv4_pool),
                slot,
            )?),
            None => None,
        };
        let gateway_ipv4 = guest_ipv4.map(gateway_from_guest_ipv4);
        let guest_ipv6 = match config.interface.ipv6_address {
            Some(address) => Some(address),
            None if guest_families.ipv6 => Some(derive_guest_ipv6(
                config
                    .interface
                    .ipv6_pool
                    .unwrap_or_else(default_guest_ipv6_pool),
                slot,
            )?),
            None => None,
        };
        let gateway_ipv6 = guest_ipv6.map(gateway_from_guest_ipv6);

        let tcp_nagle = config.tcp_nagle.unwrap_or(false);
        if tcp_nagle {
            tracing::info!("Nagle enabled for guest-facing TCP relays");
        }

        // Packet queue capacity is independent of the optional connection cap:
        // a large cap must not allocate a correspondingly large packet queue.
        // Stored launch configs bypass the builder, so validate the range again here.
        let revalidation_grace = match config.dns_expiry_grace_secs {
            None => Duration::ZERO,
            Some(secs) if secs <= MAX_DNS_EXPIRY_GRACE_SECS => Duration::from_secs(secs),
            Some(secs) => return Err(NetworkInitError::InvalidDnsExpiryGrace { secs }),
        };
        let revalidation_grace = if config.strict {
            Duration::ZERO
        } else {
            revalidation_grace
        };
        let shared = Arc::new(
            SharedState::builder(DEFAULT_QUEUE_CAPACITY)
                .revalidation_grace(revalidation_grace)
                .tcp_nagle(tcp_nagle)
                .policy_events(policy_events)
                .build(),
        );
        shared.set_host_networks(
            host_routes.host_ipv4.clone(),
            host_routes.host_ipv4_networks.clone(),
            host_routes.host_ipv6.clone(),
            host_routes.host_ipv6_networks.clone(),
        );

        shared.set_http_config(config.http.clone());
        if let Some(prefix) = config
            .nat64_prefixes
            .iter()
            .find(|prefix| prefix.prefix() != 96)
        {
            return Err(NetworkInitError::InvalidNat64Prefix {
                raw: prefix.to_string(),
            });
        }
        shared.set_nat64_prefixes(config.nat64_prefixes.clone());
        // Every write path validates rate limiters (`NetworkBuilder::build`),
        // but a stored config bypasses the builder: fail startup cleanly
        // instead of panicking on a corrupted spec.
        if config.rate_limiter.as_ref().is_some_and(|rate_limiter| {
            rate_limiter.egress.is_none() && rate_limiter.ingress.is_none()
        }) {
            return Err(NetworkInitError::EmptyNetworkRateLimiter);
        }
        config
            .rate_limiter
            .as_ref()
            .and_then(|rate_limiter| rate_limiter.ingress.as_ref())
            .map(RateLimiterConfig::validate)
            .transpose()
            .map_err(|source| NetworkInitError::InvalidRateLimit {
                direction: NetworkRateLimitDirection::Ingress,
                source,
            })?;
        config
            .rate_limiter
            .as_ref()
            .and_then(|rate_limiter| rate_limiter.egress.as_ref())
            .map(RateLimiterConfig::validate)
            .transpose()
            .map_err(|source| NetworkInitError::InvalidRateLimit {
                direction: NetworkRateLimitDirection::Egress,
                source,
            })?;
        let backend = SmoltcpBackend::new(shared.clone());

        let secrets = SecretsHandle::new(config.secrets.clone());
        let tls_state = if config.tls.enabled {
            Some(Arc::new(TlsState::new(
                config.tls.clone(),
                secrets.clone(),
            )?))
        } else {
            None
        };

        Ok(Self {
            config: resolved_config,
            platform_policy,
            shared,
            backend: Some(backend),
            poll_handle: None,
            activation_gate: None,
            guest_mac,
            gateway_mac,
            mtu,
            guest_ipv4,
            gateway_ipv4,
            guest_ipv6,
            gateway_ipv6,
            tls_state,
            secrets,
        })
    }

    /// Defer packet processing and port forwarding until explicitly activated.
    ///
    /// Select this before [`start`](Self::start). Startup still claims host ports immediately.
    /// Activation replaces those sockets to discard traffic queued during restore.
    pub fn defer_activation(&mut self) -> NetworkActivationHandle {
        assert!(
            self.poll_handle.is_none(),
            "network activation can only be deferred before start"
        );
        let gate = Arc::new(NetworkActivationGate {
            state: Mutex::new(NetworkActivationState::default()),
            changed: Condvar::new(),
        });
        self.activation_gate = Some(Arc::clone(&gate));
        NetworkActivationHandle { gate }
    }

    fn platform_policy(deployment_profile: DeploymentProfile) -> Option<NetworkPolicy> {
        match deployment_profile {
            DeploymentProfile::SingleTenant => None,
            DeploymentProfile::MultiTenant => {
                Some(NetworkPolicy::from_profiles([NetworkProfile::Public]))
            }
        }
    }

    /// Get the gateway IPs for virtio-net configuration and domain-based policy rules.
    fn gateway_ips(&self) -> GatewayIps {
        GatewayIps {
            ipv4: self.gateway_ipv4,
            ipv6: self.gateway_ipv6,
        }
    }

    /// Claim published host ports and start the smoltcp poll thread.
    ///
    /// Must be called before VM boot. Requires a tokio runtime handle for
    /// spawning proxy tasks, DNS resolution, and published port listeners.
    ///
    /// # Errors
    ///
    /// Fails if a published host port cannot be claimed. No poll thread starts in that case.
    pub fn start(
        &mut self,
        tokio_handle: tokio::runtime::Handle,
    ) -> Result<(), PublishedPortBindError> {
        let shared = self.shared.clone();
        let poll_config = PollLoopConfig {
            gateway_mac: self.gateway_mac,
            guest_mac: self.guest_mac,
            gateway: self.gateway_ips(),
            guest_ipv4: self.guest_ipv4,
            guest_ipv6: self.guest_ipv6,
            mtu: self.mtu as usize,
        };
        let config = self.config.config();
        let network_policy = config.policy.clone();
        let platform_policy = self.platform_policy.clone();
        let dns_config = config.dns.clone();
        let tls_state = self.tls_state.clone();
        let tcp_accept_queue_size = config.tcp_accept_queue_size.unwrap_or_default();
        let published_ports = {
            // Install reservations under the same lock used to activate them.
            let mut activation = self
                .activation_gate
                .as_ref()
                .map(|gate| gate.state.lock().unwrap());
            let ports = BoundPublishedPorts::bind(
                &config.ports,
                tcp_accept_queue_size,
                self.guest_ipv4,
                self.guest_ipv6,
                self.gateway_ipv4,
                self.gateway_ipv6,
                &tokio_handle,
            )?;
            if let Some(state) = activation.as_mut() {
                state.reserved = Some((ports, tokio_handle.clone()));
                None
            } else {
                Some(ports)
            }
        };
        let strict = config.strict;
        let max_tcp_connections = config.max_tcp_connections.and_then(ConnectionLimit::cap);
        let max_udp_connections = config.max_udp_connections;
        let max_inbound_tcp_connections = config.max_inbound_tcp_connections;
        let secrets = self.secrets.clone();
        let activation_gate = self.activation_gate.take();
        let outbound_proxy = self.config.outbound_proxy().cloned().map(Arc::new);

        self.poll_handle = Some(
            std::thread::Builder::new()
                .name("smoltcp-poll".into())
                .spawn(move || {
                    let published_ports = if let Some(gate) = activation_gate {
                        let Some(ports) = gate.wait() else {
                            return;
                        };
                        ports
                    } else {
                        published_ports.expect("cold network owns its published ports")
                    };
                    poll::smoltcp_poll_loop(
                        shared,
                        poll_config,
                        network_policy,
                        platform_policy,
                        dns_config,
                        tls_state,
                        published_ports,
                        strict,
                        max_tcp_connections,
                        max_udp_connections,
                        max_inbound_tcp_connections,
                        tokio_handle,
                        secrets,
                        outbound_proxy,
                    );
                })
                .expect("failed to spawn smoltcp poll thread"),
        );

        Ok(())
    }

    /// Take the `NetBackend` for `VmBuilder::net()`. One-shot.
    pub fn take_backend(&mut self) -> Box<dyn NetBackend + Send> {
        Box::new(self.backend.take().expect("backend already taken"))
    }

    /// Guest MAC address for `VmBuilder::net().mac()`.
    pub fn guest_mac(&self) -> [u8; 6] {
        self.guest_mac
    }

    /// Generate `MSB_NET*` environment variables for the guest.
    ///
    /// The guest init (`agentd`) reads these to configure the network
    /// interface via ioctls + netlink.
    pub fn guest_env_vars(&self) -> Vec<(String, String)> {
        let mut vars = vec![
            (
                ENV_NET.into(),
                format!(
                    "iface=eth0,mac={},mtu={}",
                    format_mac(self.guest_mac),
                    self.mtu,
                ),
            ),
            (ENV_HOST_ALIAS.into(), crate::HOST_ALIAS.into()),
        ];

        if let (Some(guest), Some(gateway)) = (self.guest_ipv4, self.gateway_ipv4) {
            vars.push((
                ENV_NET_IPV4.into(),
                format!("addr={guest}/30,gw={gateway},dns={gateway}"),
            ));
        }

        if let (Some(guest), Some(gateway)) = (self.guest_ipv6, self.gateway_ipv6) {
            vars.push((
                ENV_NET_IPV6.into(),
                format!("addr={guest}/64,gw={gateway},dns={gateway}"),
            ));
        }

        // Auto-expose secret placeholders as environment variables.
        for secret in &self.config.config().secrets.secrets {
            vars.push((secret.env_var.clone(), secret.placeholder.clone()));
        }

        vars
    }

    /// Build the typed network payload consumed by agentd during bootstrap.
    pub fn guest_bootstrap_network(&self) -> BootstrapNetwork {
        BootstrapNetwork {
            interface: "eth0".to_string(),
            mac: self.guest_mac,
            mtu: self.mtu,
            ipv4: self
                .guest_ipv4
                .zip(self.gateway_ipv4)
                .map(|(address, gateway)| BootstrapIpv4 {
                    address,
                    prefix_len: 30,
                    gateway,
                    dns: Some(gateway),
                }),
            ipv6: self
                .guest_ipv6
                .zip(self.gateway_ipv6)
                .map(|(address, gateway)| BootstrapIpv6 {
                    address,
                    prefix_len: 64,
                    gateway,
                    dns: Some(gateway),
                }),
        }
    }

    /// Return the stable hostname used by guests to address the host gateway.
    pub fn guest_host_alias(&self) -> &'static str {
        crate::HOST_ALIAS
    }

    /// Return guest-visible secret placeholders for the baseline environment.
    ///
    /// Real secret values stay in the host-side network handler and never
    /// enter this payload.
    pub fn guest_secret_env(&self) -> Vec<BootstrapEnvVar> {
        self.config
            .config()
            .secrets
            .secrets
            .iter()
            .map(|secret| BootstrapEnvVar {
                key: secret.env_var.clone(),
                value: secret.placeholder.clone(),
            })
            .collect()
    }

    /// CA certificate PEM bytes if TLS interception is enabled.
    ///
    /// Write to the runtime mount before VM boot so the guest can trust it.
    pub fn ca_cert_pem(&self) -> Option<Vec<u8>> {
        self.tls_state.as_ref().map(|s| s.ca_cert_pem())
    }

    /// Host-trusted CA bundle to ship into the guest, if
    /// [`crate::config::NetworkConfig::trust_host_cas`] is enabled.
    ///
    /// Returned PEM may concatenate CAs that the Mozilla root bundle in
    /// the guest already trusts; duplicates are harmless and saved the
    /// cost of computing a delta. Returns `None` when the host store is
    /// empty or the feature is disabled.
    pub fn host_cas_cert_pem(&self) -> Option<Vec<u8>> {
        if !self.config.config().trust_host_cas {
            return None;
        }
        crate::engine::tls::host_cas::collect_host_cas()
    }

    /// Create a handle for wiring runtime termination into the network stack.
    pub fn termination_handle(&self) -> TerminationHandle {
        TerminationHandle {
            shared: self.shared.clone(),
        }
    }

    /// Create a handle for reading aggregate network counters.
    pub fn metrics_handle(&self) -> MetricsHandle {
        MetricsHandle {
            shared: self.shared.clone(),
        }
    }

    /// Live-swappable view of the secrets configuration. The runtime control
    /// socket uses it to apply secret rotation, removal, and allowed-host
    /// updates without restarting the sandbox.
    pub fn secrets_handle(&self) -> SecretsHandle {
        self.secrets.clone()
    }
}

impl NetworkActivationHandle {
    /// Replace startup sockets and release a deferred network exactly once.
    ///
    /// # Errors
    ///
    /// If replacement fails, all reservations are released and later calls return
    /// the same error. Traffic remains disabled.
    pub fn activate(&self) -> Result<(), Arc<PublishedPortBindError>> {
        let mut state = self.gate.state.lock().unwrap();
        if let Some(error) = &state.failure {
            return Err(Arc::clone(error));
        }
        if state.active {
            return Ok(());
        }

        if let Some((mut ports, runtime)) = state.reserved.take() {
            if let Err(error) = ports.replace(&runtime) {
                let error = Arc::new(error);
                state.failure = Some(Arc::clone(&error));
                self.gate.changed.notify_all();
                return Err(error);
            }
            state.reserved = Some((ports, runtime));
        }

        state.active = true;
        self.gate.changed.notify_all();
        Ok(())
    }
}

impl NetworkActivationGate {
    fn wait(&self) -> Option<BoundPublishedPorts> {
        let mut state = self.state.lock().unwrap();
        while !state.active && state.failure.is_none() {
            state = self.changed.wait(state).unwrap();
        }
        state.reserved.take().map(|(ports, _)| ports)
    }
}

impl TerminationHandle {
    /// Install the termination hook.
    pub fn set_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        self.shared.set_termination_hook(hook);
    }
}

impl MetricsHandle {
    /// Total guest -> runtime bytes observed at the virtio-net boundary.
    pub fn tx_bytes(&self) -> u64 {
        self.shared.tx_bytes()
    }

    /// Total runtime -> guest bytes observed at the virtio-net boundary.
    pub fn rx_bytes(&self) -> u64 {
        self.shared.rx_bytes()
    }

    /// Published TCP connections rejected by the bounded admission queue.
    pub fn inbound_tcp_rejected(&self) -> u64 {
        self.shared.inbound_tcp_rejected()
    }

    /// Outbound TCP connections rejected because this sandbox reached its active cap.
    pub fn outbound_tcp_rejected(&self) -> u64 {
        self.shared.outbound_tcp_rejected()
    }

    /// Outbound UDP sessions evicted because this sandbox reached its session cap.
    pub fn outbound_udp_evicted(&self) -> u64 {
        self.shared.outbound_udp_evicted()
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Apply the platform-owned configuration floor before network resources are created.
///
/// Policy rules are deliberately not flattened here. The poll loop evaluates
/// the platform public-network policy and the tenant policy independently so a
/// broad tenant allow can never outrank the platform floor, while a tenant deny
/// still remains effective.
///
/// `multi_tenant` contains the operator-owned settings.
fn enforce_deployment_profile(
    config: &mut ResolvedNetworkConfig,
    profile: DeploymentProfile,
    multi_tenant: &MultiTenantConfig,
) -> Result<(), NetworkInitError> {
    if profile == DeploymentProfile::SingleTenant {
        return Ok(());
    }

    config.clear_outbound_proxy();

    let config = config.config_mut();
    config
        .max_tcp_connections
        .get_or_insert(ConnectionLimit::Limited(
            DEFAULT_MULTI_TENANT_MAX_TCP_CONNECTIONS,
        ));
    config
        .max_udp_connections
        .get_or_insert(ConnectionLimit::Limited(
            DEFAULT_MULTI_TENANT_MAX_UDP_CONNECTIONS,
        ));
    let interface_overridden = config.interface.mac.is_some()
        || config.interface.mtu.is_some()
        || config.interface.ipv4_address.is_some()
        || config.interface.ipv4_pool.is_some()
        || config.interface.ipv6_address.is_some()
        || config.interface.ipv6_pool.is_some();
    let had_published_ports = !config.ports.is_empty();
    let had_custom_nameservers = !config.dns.nameservers.is_empty();
    let disabled_rebind_protection = !config.dns.rebind_protection;
    let trusted_host_cas = config.trust_host_cas;
    let had_outbound_proxy = config.outbound_proxy.is_some();
    config.interface = Default::default();
    config.ports.clear();
    config.dns.nameservers = multi_tenant.resolve_nameservers()?;
    config.dns.rebind_protection = true;
    config.trust_host_cas = false;
    if interface_overridden
        || had_published_ports
        || had_custom_nameservers
        || disabled_rebind_protection
        || trusted_host_cas
        || had_outbound_proxy
    {
        tracing::warn!(
            interface_overridden,
            had_published_ports,
            had_custom_nameservers,
            disabled_rebind_protection,
            trusted_host_cas,
            had_outbound_proxy,
            "multi-tenant deployment profile overrode unsafe network configuration"
        );
    }

    Ok(())
}

/// Derive a guest MAC address from the sandbox slot.
///
/// Format: `02:ms:bx:SS:SS:02` where SS:SS encodes the slot.
fn derive_guest_mac(slot: u16) -> [u8; 6] {
    let s = slot.to_be_bytes();
    [0x02, 0x6d, 0x73, s[0], s[1], 0x02]
}

/// Derive a gateway MAC address from the sandbox slot.
///
/// Format: `02:ms:bx:SS:SS:01`.
fn derive_gateway_mac(slot: u16) -> [u8; 6] {
    let s = slot.to_be_bytes();
    [0x02, 0x6d, 0x73, s[0], s[1], 0x01]
}

/// Derive a guest IPv4 address from the sandbox slot.
///
/// Pool: `172.16.0.0/12` by default. Each slot gets a `/30` block (4 IPs).
/// Guest is at offset +2 in the block.
fn derive_guest_ipv4(pool: Ipv4Network, slot: u16) -> Result<Ipv4Addr, NetworkInitError> {
    let capacity = 30_u8
        .checked_sub(pool.prefix())
        .map(|host_bits| 1_u32 << host_bits)
        .ok_or(NetworkInitError::Ipv4PoolCapacity { pool, slot })?;
    if u32::from(slot) >= capacity {
        return Err(NetworkInitError::Ipv4PoolCapacity { pool, slot });
    }

    let base = u32::from(pool.network());
    let offset = u32::from(slot) * 4 + 2; // +2 = guest within /30
    Ok(Ipv4Addr::from(base + offset))
}

/// Gateway IPv4 from guest IPv4: guest - 1 (offset +1 in the /30 block).
fn gateway_from_guest_ipv4(guest: Ipv4Addr) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(guest) - 1)
}

fn default_guest_ipv4_pool() -> Ipv4Network {
    Ipv4Network::new(Ipv4Addr::new(172, 16, 0, 0), 12)
        .expect("default IPv4 pool must be a valid network")
}

/// Derive a guest IPv6 address from the sandbox slot.
///
/// Pool: `fd42:6d73:62::/48`. Each slot gets a `/64` prefix.
/// Guest is `::2` in its prefix.
fn derive_guest_ipv6(pool: Ipv6Network, slot: u16) -> Result<Ipv6Addr, NetworkInitError> {
    let capacity = 64_u8
        .checked_sub(pool.prefix())
        .map(|host_bits| 1_u128 << host_bits)
        .ok_or(NetworkInitError::Ipv6PoolCapacity { pool, slot })?;
    if u128::from(slot) >= capacity {
        return Err(NetworkInitError::Ipv6PoolCapacity { pool, slot });
    }

    let base = u128::from(pool.network());
    let offset = u128::from(slot) << 64;
    Ok(Ipv6Addr::from(base + offset + 2))
}

/// Gateway IPv6 from guest IPv6: `::1` in the same prefix.
fn gateway_from_guest_ipv6(guest: Ipv6Addr) -> Ipv6Addr {
    let segs = guest.segments();
    Ipv6Addr::new(segs[0], segs[1], segs[2], segs[3], 0, 0, 0, 1)
}

fn default_guest_ipv6_pool() -> Ipv6Network {
    Ipv6Network::new(Ipv6Addr::new(0xfd42, 0x6d73, 0x0062, 0, 0, 0, 0, 0), 48)
        .expect("default IPv6 pool must be a valid network")
}

/// Format a MAC address as `xx:xx:xx:xx:xx:xx`.
fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
#[path = "network/test_support.rs"]
pub(super) mod test_support;

#[cfg(test)]
#[path = "network/tcp_connect_tests.rs"]
mod tcp_connect_tests;

#[cfg(test)]
#[path = "network/published_ports_tests.rs"]
mod published_ports_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{EnvNetworkSecretResolver, NetworkConfig, PortProtocol, PublishedPort};
    use crate::netstack::shared::ResolvedHostnameFamily;

    fn resolved(config: NetworkConfig) -> ResolvedNetworkConfig {
        config.resolve(&EnvNetworkSecretResolver).unwrap()
    }

    fn routes(ipv4: bool, ipv6: bool) -> HostRoutes {
        HostRoutes {
            ipv4,
            ipv6,
            ..HostRoutes::default()
        }
    }

    #[test]
    fn dns_expiry_grace_respects_strict_mode_and_missing_fields() {
        let address = Ipv4Addr::new(198, 51, 100, 23).into();
        for (strict, grace, allowed) in [
            (true, Some(60), false),
            (true, Some(0), false),
            (false, None, false),
            (false, Some(0), false),
            (false, Some(60), true),
        ] {
            let config = NetworkConfig {
                strict,
                dns_expiry_grace_secs: grace,
                ..NetworkConfig::default()
            };
            let network = SmoltcpNetwork::build(
                resolved(config),
                7,
                DeploymentProfile::SingleTenant,
                &MultiTenantConfig::default(),
                routes(true, false),
            )
            .unwrap();
            assert!(network.shared.cache_resolved_hostname(
                "pool.example",
                ResolvedHostnameFamily::Ipv4,
                [address],
                Duration::ZERO,
            ));

            let renewed = network.shared.renew_recent_resolved_hostname(
                "pool.example",
                ResolvedHostnameFamily::Ipv4,
                address,
                Duration::from_secs(60),
            );

            assert_eq!(renewed, allowed, "strict={strict}, grace={grace:?}");
            assert!(!network.shared.any_resolved_hostname(address, |_| true));
        }
    }

    #[test]
    fn captured_gateway_survives_new_slots_without_sharing_backends() {
        let mut source_config = NetworkConfig::default();
        // A user-supplied guest MAC cannot reveal the source gateway's slot.
        source_config.interface.mac = Some([2, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
        let source = SmoltcpNetwork::build(
            resolved(source_config),
            7,
            DeploymentProfile::SingleTenant,
            &MultiTenantConfig::default(),
            routes(true, true),
        )
        .unwrap();
        let mut config = NetworkConfig::default();
        config.interface.mac = Some(source.guest_mac);
        config.interface.ipv4_address = source.guest_ipv4;
        config.interface.ipv6_address = source.guest_ipv6;
        for slot in [8, 400] {
            let child = SmoltcpNetwork::build(
                resolved(config.clone()),
                slot,
                DeploymentProfile::SingleTenant,
                &MultiTenantConfig::default(),
                routes(true, true),
            )
            .unwrap()
            .with_captured_gateway_mac(source.gateway_mac)
            .unwrap();
            assert_eq!(child.gateway_mac, source.gateway_mac);
            assert_eq!(child.gateway_ipv4, source.gateway_ipv4);
            assert_eq!(child.gateway_ipv6, source.gateway_ipv6);
            assert_eq!(child.guest_mac, source.guest_mac);
            assert!(!Arc::ptr_eq(&child.shared, &source.shared));
        }
        assert_eq!(source.gateway_mac, SmoltcpNetwork::default_gateway_mac(7));
    }

    #[test]
    fn captured_gateway_rejects_unusable_ethernet_addresses() {
        for mac in [[0; 6], [1, 2, 3, 4, 5, 6], derive_guest_mac(8)] {
            let network = SmoltcpNetwork::build(
                resolved(NetworkConfig::default()),
                8,
                DeploymentProfile::SingleTenant,
                &MultiTenantConfig::default(),
                routes(true, true),
            )
            .unwrap();
            assert!(matches!(
                network.with_captured_gateway_mac(mac),
                Err(NetworkInitError::InvalidGatewayMac)
            ));
        }
    }

    #[test]
    fn deferred_activation_blocks_until_released() {
        let mut network = SmoltcpNetwork::build(
            resolved(NetworkConfig::default()),
            0,
            DeploymentProfile::SingleTenant,
            &MultiTenantConfig::default(),
            routes(true, false),
        )
        .unwrap();
        let handle = network.defer_activation();
        let gate = Arc::clone(network.activation_gate.as_ref().unwrap());
        let (released_tx, released_rx) = std::sync::mpsc::channel();
        let waiter = std::thread::spawn(move || {
            let _ = gate.wait();
            released_tx.send(()).unwrap();
        });

        assert!(
            released_rx
                .recv_timeout(std::time::Duration::from_millis(25))
                .is_err(),
            "deferred network became active before explicit release"
        );
        handle.activate().unwrap();
        released_rx
            .recv_timeout(std::time::Duration::from_secs(1))
            .unwrap();
        waiter.join().unwrap();
    }

    #[test]
    fn derive_addresses_slot_0() {
        assert_eq!(derive_guest_mac(0), [0x02, 0x6d, 0x73, 0x00, 0x00, 0x02]);
        assert_eq!(derive_gateway_mac(0), [0x02, 0x6d, 0x73, 0x00, 0x00, 0x01]);
        assert_eq!(
            derive_guest_ipv4(default_guest_ipv4_pool(), 0).unwrap(),
            Ipv4Addr::new(172, 16, 0, 2)
        );
        assert_eq!(
            gateway_from_guest_ipv4(Ipv4Addr::new(172, 16, 0, 2)),
            Ipv4Addr::new(172, 16, 0, 1)
        );
    }

    #[test]
    fn multi_tenant_profile_sanitizes_host_owned_network_controls() {
        let mut config = NetworkConfig::default();
        config.interface.mac = Some([2, 3, 4, 5, 6, 7]);
        config.interface.mtu = Some(9000);
        config.ports.push(PublishedPort {
            host_port: 8080,
            guest_port: 80,
            protocol: PortProtocol::Tcp,
            host_bind: Ipv4Addr::UNSPECIFIED.into(),
        });
        config.dns.nameservers = vec!["10.0.0.53".parse::<Nameserver>().unwrap()];
        config.dns.rebind_protection = false;
        config.trust_host_cas = true;
        config.outbound_proxy = Some(crate::proxy::OutboundProxy::Socks5 {
            address: "127.0.0.1:1080".parse().unwrap(),
            credentials: None,
        });
        config.max_tcp_connections = Some(ConnectionLimit::from(257));
        config.policy = NetworkPolicy::allow_all();
        let mut resolved = resolved(config);

        enforce_deployment_profile(
            &mut resolved,
            DeploymentProfile::MultiTenant,
            &MultiTenantConfig::default(),
        )
        .unwrap();
        let config = resolved.config();

        assert!(config.interface.mac.is_none());
        assert!(config.interface.mtu.is_none());
        assert!(config.ports.is_empty());
        assert_eq!(
            config.dns.nameservers,
            ["1.1.1.1:53".parse().unwrap(), "1.0.0.1:53".parse().unwrap()]
        );
        assert!(config.dns.rebind_protection);
        assert!(!config.trust_host_cas);
        assert!(config.outbound_proxy.is_none());
        assert_eq!(config.max_tcp_connections, Some(ConnectionLimit::from(257)));
        assert!(resolved.config().outbound_proxy.is_none());
        assert!(resolved.outbound_proxy().is_none());
        // Tenant policy stays intact and is intersected with the platform
        // policy at evaluation time instead of being reordered or flattened.
        assert!(config.policy.default_egress.is_allow());
    }

    #[test]
    fn multi_tenant_profile_uses_operator_nameservers() {
        let operator = MultiTenantConfig {
            nameservers: Some(vec![
                "9.9.9.9".parse().unwrap(),
                "2620:fe::fe".parse().unwrap(),
            ]),
        };
        let mut config = NetworkConfig::default();
        config.dns.nameservers = vec!["10.0.0.53".parse().unwrap()];
        let mut config = resolved(config);

        enforce_deployment_profile(&mut config, DeploymentProfile::MultiTenant, &operator).unwrap();

        assert_eq!(
            config.config().dns.nameservers,
            vec![
                "9.9.9.9:53".parse::<Nameserver>().unwrap(),
                "[2620:fe::fe]:53".parse::<Nameserver>().unwrap(),
            ]
        );
    }

    #[test]
    fn multi_tenant_nameservers_reject_an_empty_operator_list() {
        let config = MultiTenantConfig {
            nameservers: Some(vec![]),
        };
        let result = config.resolve_nameservers();

        assert!(matches!(
            result,
            Err(NetworkInitError::EmptyMultiTenantNameservers)
        ));
    }

    #[test]
    fn deployment_profile_defaults_and_explicit_connection_limits() {
        for profile in [
            DeploymentProfile::SingleTenant,
            DeploymentProfile::MultiTenant,
        ] {
            for requested in [None, Some(0), Some(64), Some(4096)] {
                let config: NetworkConfig =
                    serde_json::from_value(serde_json::json!({"max_tcp_connections": requested}))
                        .unwrap();
                let mut config = resolved(config);
                // Exercise the serialized runtime launch boundary as well.
                config = serde_json::from_value(serde_json::to_value(config).unwrap()).unwrap();
                enforce_deployment_profile(&mut config, profile, &MultiTenantConfig::default())
                    .unwrap();
                let expected = requested
                    .or(match profile {
                        DeploymentProfile::SingleTenant => None,
                        DeploymentProfile::MultiTenant => Some(1024),
                    })
                    .and_then(NonZeroUsize::new);
                assert_eq!(
                    config
                        .config()
                        .max_tcp_connections
                        .and_then(ConnectionLimit::cap),
                    expected
                );
                // Applying the profile again must preserve the resolved value.
                enforce_deployment_profile(&mut config, profile, &MultiTenantConfig::default())
                    .unwrap();
                assert_eq!(
                    config
                        .config()
                        .max_tcp_connections
                        .and_then(ConnectionLimit::cap),
                    expected
                );
            }
        }
    }

    #[test]
    fn deployment_profiles_resolve_udp_defaults_and_preserve_overrides() {
        for profile in [
            DeploymentProfile::SingleTenant,
            DeploymentProfile::MultiTenant,
        ] {
            for requested in [None, Some(0), Some(7), Some(4096)] {
                let config: NetworkConfig = serde_json::from_value(serde_json::json!({
                    "max_udp_connections": requested
                }))
                .unwrap();
                let mut config = resolved(config);
                let expected = requested
                    .or(match profile {
                        DeploymentProfile::SingleTenant => None,
                        DeploymentProfile::MultiTenant => Some(1024),
                    })
                    .map(ConnectionLimit::from);
                enforce_deployment_profile(&mut config, profile, &MultiTenantConfig::default())
                    .unwrap();
                assert_eq!(config.config().max_udp_connections, expected);
                enforce_deployment_profile(&mut config, profile, &MultiTenantConfig::default())
                    .unwrap();
                assert_eq!(config.config().max_udp_connections, expected);
            }
        }
    }

    #[test]
    fn single_tenant_profile_preserves_requested_network_controls() {
        let mut config = NetworkConfig::default();
        config.interface.mtu = Some(9000);
        config.dns.rebind_protection = false;
        config.dns.nameservers = vec!["dns.example:5353".parse().unwrap()];
        config.trust_host_cas = true;
        config.outbound_proxy = Some(crate::proxy::OutboundProxy::Socks5 {
            address: "127.0.0.1:1080".parse().unwrap(),
            credentials: None,
        });

        let mut resolved = resolved(config);
        let operator = MultiTenantConfig {
            nameservers: Some(vec!["9.9.9.9".parse().unwrap()]),
        };
        enforce_deployment_profile(&mut resolved, DeploymentProfile::SingleTenant, &operator)
            .unwrap();
        let config = resolved.config();

        assert_eq!(config.interface.mtu, Some(9000));
        assert!(!config.dns.rebind_protection);
        assert_eq!(
            config.dns.nameservers,
            ["dns.example:5353".parse::<Nameserver>().unwrap()]
        );
        assert!(config.trust_host_cas);
        assert!(config.outbound_proxy.is_some());
    }

    #[test]
    fn derive_addresses_slot_1() {
        assert_eq!(
            derive_guest_ipv4(default_guest_ipv4_pool(), 1).unwrap(),
            Ipv4Addr::new(172, 16, 0, 6)
        );
        assert_eq!(
            gateway_from_guest_ipv4(Ipv4Addr::new(172, 16, 0, 6)),
            Ipv4Addr::new(172, 16, 0, 5)
        );
    }

    #[test]
    fn derive_addresses_max_slot() {
        assert_eq!(
            derive_guest_mac(u16::MAX),
            [0x02, 0x6d, 0x73, 0xff, 0xff, 0x02]
        );
        assert_eq!(
            derive_guest_ipv4(default_guest_ipv4_pool(), u16::MAX).unwrap(),
            Ipv4Addr::new(172, 19, 255, 254)
        );
        assert_eq!(
            derive_guest_ipv6(default_guest_ipv6_pool(), u16::MAX).unwrap(),
            "fd42:6d73:62:ffff::2".parse::<Ipv6Addr>().unwrap()
        );
    }

    #[test]
    fn derive_addresses_custom_ipv4_pool() {
        let pool = "172.31.240.0/24".parse::<Ipv4Network>().unwrap();
        assert_eq!(
            derive_guest_ipv4(pool, 0).unwrap(),
            Ipv4Addr::new(172, 31, 240, 2)
        );
        assert_eq!(
            derive_guest_ipv4(pool, 63).unwrap(),
            Ipv4Addr::new(172, 31, 240, 254)
        );
    }

    #[test]
    fn custom_ipv4_pool_capacity_is_a_typed_error() {
        let pool = "172.31.240.0/24".parse::<Ipv4Network>().unwrap();
        assert!(matches!(
            derive_guest_ipv4(pool, 64),
            Err(NetworkInitError::Ipv4PoolCapacity { slot: 64, .. })
        ));

        let pool = "172.31.240.0/31".parse::<Ipv4Network>().unwrap();
        assert!(matches!(
            derive_guest_ipv4(pool, 0),
            Err(NetworkInitError::Ipv4PoolCapacity { slot: 0, .. })
        ));
    }

    #[test]
    fn derive_ipv6_slot_0() {
        assert_eq!(
            derive_guest_ipv6(default_guest_ipv6_pool(), 0).unwrap(),
            "fd42:6d73:62:0::2".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(
            gateway_from_guest_ipv6(derive_guest_ipv6(default_guest_ipv6_pool(), 0).unwrap()),
            "fd42:6d73:62:0::1".parse::<Ipv6Addr>().unwrap()
        );
    }

    #[test]
    fn derive_addresses_custom_ipv6_pool() {
        let pool = "fd7a:115c:a1e0:100::/56".parse::<Ipv6Network>().unwrap();
        assert_eq!(
            derive_guest_ipv6(pool, 0).unwrap(),
            "fd7a:115c:a1e0:100::2".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(
            derive_guest_ipv6(pool, 3).unwrap(),
            "fd7a:115c:a1e0:103::2".parse::<Ipv6Addr>().unwrap()
        );
    }

    #[test]
    fn custom_ipv6_pool_capacity_is_a_typed_error() {
        let pool = "fd7a:115c:a1e0:100::/62".parse::<Ipv6Network>().unwrap();
        assert!(matches!(
            derive_guest_ipv6(pool, 4),
            Err(NetworkInitError::Ipv6PoolCapacity { slot: 4, .. })
        ));

        let pool = "fd7a:115c:a1e0:100::/65".parse::<Ipv6Network>().unwrap();
        assert!(matches!(
            derive_guest_ipv6(pool, 0),
            Err(NetworkInitError::Ipv6PoolCapacity { slot: 0, .. })
        ));
    }

    #[test]
    fn format_mac_address() {
        assert_eq!(
            format_mac([0x02, 0x6d, 0x73, 0x00, 0x00, 0x01]),
            "02:6d:73:00:00:01"
        );
    }

    #[test]
    fn guest_env_vars_includes_ipv4_when_host_has_v4_route() {
        let net = SmoltcpNetwork::build(
            resolved(NetworkConfig::default()),
            0,
            DeploymentProfile::SingleTenant,
            &MultiTenantConfig::default(),
            routes(true, false),
        )
        .unwrap();
        let vars = net.guest_env_vars();

        assert_eq!(vars.len(), 3);
        assert_eq!(vars[0].0, ENV_NET);
        assert!(vars[0].1.contains("iface=eth0"));
        assert_eq!(vars[1].0, ENV_HOST_ALIAS);
        assert_eq!(vars[1].1, crate::HOST_ALIAS);
        assert_eq!(vars[2].0, ENV_NET_IPV4);
        assert!(vars[2].1.contains("/30"));
    }

    #[test]
    fn guest_env_vars_includes_ipv6_when_host_has_v6_route() {
        let net = SmoltcpNetwork::build(
            resolved(NetworkConfig::default()),
            0,
            DeploymentProfile::SingleTenant,
            &MultiTenantConfig::default(),
            routes(true, true),
        )
        .unwrap();
        let vars = net.guest_env_vars();

        assert_eq!(vars.len(), 4);
        assert_eq!(vars[0].0, ENV_NET);
        assert_eq!(vars[1].0, ENV_HOST_ALIAS);
        assert_eq!(vars[2].0, ENV_NET_IPV4);
        assert_eq!(vars[3].0, ENV_NET_IPV6);
        assert!(vars[3].1.contains("/64"));
    }

    #[test]
    fn guest_env_vars_omit_ipv6_without_host_route() {
        let net = SmoltcpNetwork::build(
            resolved(NetworkConfig::default()),
            0,
            DeploymentProfile::SingleTenant,
            &MultiTenantConfig::default(),
            routes(true, false),
        )
        .unwrap();
        let vars = net.guest_env_vars();

        assert!(!vars.iter().any(|(k, _)| k == ENV_NET_IPV6));
    }

    #[test]
    fn guest_env_vars_omit_ipv4_without_host_route() {
        let net = SmoltcpNetwork::build(
            resolved(NetworkConfig::default()),
            0,
            DeploymentProfile::SingleTenant,
            &MultiTenantConfig::default(),
            routes(false, true),
        )
        .unwrap();
        let vars = net.guest_env_vars();

        assert_eq!(vars.len(), 3);
        assert_eq!(vars[0].0, ENV_NET);
        assert_eq!(vars[1].0, ENV_HOST_ALIAS);
        assert_eq!(vars[2].0, ENV_NET_IPV6);
    }

    #[test]
    fn explicit_ipv6_address_overrides_missing_host_v6_route() {
        let mut config = NetworkConfig::default();
        config.interface.ipv6_address = Some("fd42:6d73:62:99::2".parse().unwrap());
        let net = SmoltcpNetwork::build(
            resolved(config),
            0,
            DeploymentProfile::SingleTenant,
            &MultiTenantConfig::default(),
            routes(true, false),
        )
        .unwrap();
        let vars = net.guest_env_vars();

        let v6 = vars
            .iter()
            .find(|(k, _)| k == ENV_NET_IPV6)
            .expect("explicit ipv6 should publish env var even without host route");
        assert!(v6.1.contains("fd42:6d73:62:99::2/64"));
    }

    #[test]
    fn published_ports_preserve_existing_address_families() {
        for (host_routes, explicit_address, profile, expected_ipv4, expected_ipv6) in [
            (
                routes(true, false),
                None,
                DeploymentProfile::SingleTenant,
                true,
                false,
            ),
            (
                routes(false, true),
                None,
                DeploymentProfile::SingleTenant,
                false,
                true,
            ),
            (
                routes(true, true),
                None,
                DeploymentProfile::SingleTenant,
                true,
                true,
            ),
            (
                routes(false, false),
                Some("fd42:6d73:62:99::2"),
                DeploymentProfile::SingleTenant,
                false,
                true,
            ),
            (
                routes(false, false),
                Some("172.20.0.2"),
                DeploymentProfile::SingleTenant,
                true,
                false,
            ),
            (
                routes(false, false),
                None,
                DeploymentProfile::MultiTenant,
                false,
                false,
            ),
        ] {
            let mut config = NetworkConfig::default();
            config.tls.enabled = false;
            let explicit_address = explicit_address.map(|address| address.parse().unwrap());
            match explicit_address {
                Some(std::net::IpAddr::V4(address)) => {
                    config.interface.ipv4_address = Some(address)
                }
                Some(std::net::IpAddr::V6(address)) => {
                    config.interface.ipv6_address = Some(address)
                }
                None => {}
            }
            config.ports.push(PublishedPort {
                host_port: 8080,
                guest_port: 8000,
                protocol: PortProtocol::Tcp,
                host_bind: Ipv4Addr::UNSPECIFIED.into(),
            });
            // Adding a missing UDP family must not switch an existing TCP target
            // from IPv6 to IPv4, or otherwise change an already-addressed guest.
            for host_bind in [Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()] {
                config.ports.push(PublishedPort {
                    host_port: 8081,
                    guest_port: 8001,
                    protocol: PortProtocol::Udp,
                    host_bind,
                });
            }
            let network = SmoltcpNetwork::build(
                resolved(config),
                7,
                profile,
                &MultiTenantConfig::default(),
                host_routes,
            )
            .unwrap();
            let bootstrap = network.guest_bootstrap_network();

            assert_eq!(bootstrap.ipv4.is_some(), expected_ipv4);
            assert_eq!(bootstrap.ipv6.is_some(), expected_ipv6);
            match explicit_address {
                Some(std::net::IpAddr::V4(address)) => {
                    assert_eq!(bootstrap.ipv4.unwrap().address, address);
                }
                Some(std::net::IpAddr::V6(address)) => {
                    assert_eq!(bootstrap.ipv6.unwrap().address, address);
                }
                None => {}
            }
        }
    }

    #[test]
    fn neither_family_active_emits_only_base_env_vars() {
        let net = SmoltcpNetwork::build(
            resolved(NetworkConfig::default()),
            0,
            DeploymentProfile::SingleTenant,
            &MultiTenantConfig::default(),
            routes(false, false),
        )
        .unwrap();
        let vars = net.guest_env_vars();

        assert_eq!(vars.len(), 2);
        assert_eq!(vars[0].0, ENV_NET);
        assert_eq!(vars[1].0, ENV_HOST_ALIAS);
    }

    #[test]
    fn guest_bootstrap_network_preserves_active_address_families() {
        let net = SmoltcpNetwork::build(
            resolved(NetworkConfig::default()),
            7,
            DeploymentProfile::SingleTenant,
            &MultiTenantConfig::default(),
            routes(true, true),
        )
        .unwrap();

        let bootstrap = net.guest_bootstrap_network();

        assert_eq!(bootstrap.interface, "eth0");
        assert_eq!(bootstrap.mac, net.guest_mac());
        assert_eq!(bootstrap.mtu, 1500);
        assert_eq!(bootstrap.ipv4.unwrap().prefix_len, 30);
        assert_eq!(bootstrap.ipv6.unwrap().prefix_len, 64);
        assert_eq!(net.guest_host_alias(), crate::HOST_ALIAS);
    }

    #[test]
    fn guest_bootstrap_network_allows_no_active_address_family() {
        let net = SmoltcpNetwork::build(
            resolved(NetworkConfig::default()),
            0,
            DeploymentProfile::SingleTenant,
            &MultiTenantConfig::default(),
            routes(false, false),
        )
        .unwrap();

        let bootstrap = net.guest_bootstrap_network();

        assert!(bootstrap.ipv4.is_none());
        assert!(bootstrap.ipv6.is_none());
    }

    #[test]
    fn large_connection_cap_does_not_preallocate_or_prevent_startup() {
        for limit in [10000, usize::MAX] {
            let mut config = NetworkConfig::default();
            config.tls.enabled = false;
            config.max_tcp_connections = Some(ConnectionLimit::from(limit));
            let net = SmoltcpNetwork::build(
                resolved(config),
                0,
                DeploymentProfile::MultiTenant,
                &MultiTenantConfig::default(),
                routes(true, false),
            );
            assert!(net.is_ok(), "large explicit cap should allow startup");
        }
    }

    /// A stored config bypasses the builder's validation, so an invalid
    /// limiter must fail startup cleanly instead of panicking.
    #[test]
    fn build_rejects_invalid_rate_limiter() {
        let mut config = NetworkConfig {
            rate_limiter: Some(microsandbox_types::NetworkRateLimiterConfig {
                egress: None,
                ingress: Some(microsandbox_types::RateLimiterConfig {
                    bandwidth: None,
                    ops: None,
                }),
            }),
            ..NetworkConfig::default()
        };
        config.tls.enabled = false;

        let err = match SmoltcpNetwork::build(
            resolved(config),
            0,
            DeploymentProfile::SingleTenant,
            &MultiTenantConfig::default(),
            routes(true, false),
        ) {
            Ok(_) => panic!("empty rate limiter should fail"),
            Err(err) => err,
        };

        assert!(matches!(
            err,
            NetworkInitError::InvalidRateLimit {
                direction: NetworkRateLimitDirection::Ingress,
                source: RateLimitConfigError::EmptyLimiter,
            }
        ));
    }
}
