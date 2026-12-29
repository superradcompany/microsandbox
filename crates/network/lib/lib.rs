//! Network configuration models and the optional host networking engine.
//!
//! The model tree is always available for SDK-side configuration. The
//! `engine` feature adds packet processing, relays, DNS forwarding, policy
//! enforcement, TLS interception, and port publishing for the `msb` runtime.

// New lints introduced in rustc 1.95 fire on existing code; addressing
// them is out of scope for the current change and tracked separately.
#![allow(
    clippy::useless_conversion,
    clippy::identity_op,
    clippy::unnecessary_cast,
    clippy::needless_update,
    clippy::manual_c_str_literals
)]

#[cfg(feature = "core")]
mod engine;
#[cfg(feature = "intercept-identity")]
#[doc(hidden)]
pub mod identity;
mod model;
pub mod proxy;

#[cfg(feature = "core")]
pub(crate) use engine::addr;
#[cfg(feature = "engine")]
#[doc(hidden)]
pub use engine::policy_event::{POLICY_EVENTS, PolicyEventPublisher};
#[cfg(feature = "engine")]
pub use engine::{icmp, network, ports, tcp, udp};
pub use model::{config, dns, policy, secrets, tls};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Static hostname the guest uses to reach the sandbox host.
///
/// The host-side DNS interceptor matches guest queries against this
/// name, and agentd writes the same name into `/etc/hosts`.
#[cfg(feature = "core")]
pub(crate) const HOST_ALIAS: &str = "host.microsandbox.internal";

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

#[doc(hidden)]
pub use config::ResolvedNetworkConfig;
#[cfg(feature = "core")]
pub use engine::dns::common::filter::{is_private_ip, is_private_ipv4, is_private_ipv6};
#[cfg(feature = "core")]
pub use engine::dns::wire_codec::{
    DNS_TYPE_A, DNS_TYPE_AAAA, DnsWireError, DnsWireResponse, build_dns_query, parse_dns_ip_answers,
};
#[cfg(feature = "core")]
pub use engine::rate_limit::RateLimiter;
#[cfg(feature = "core")]
pub use engine::tls::sni::extract_sni;
#[cfg(feature = "core")]
pub use engine::{http_deny, netstack};
#[cfg(feature = "core")]
pub use proxy::handshake::{
    ProxyHandshake, ProxyHandshakeOutcome, ProxyHandshakeTarget, decode_socks5_udp_datagram,
    encode_socks5_udp_datagram,
};
pub use proxy::{
    HttpConnectCredentials, HttpConnectProxyBuilder, OutboundProxy, OutboundProxyBuildError,
    OutboundProxyBuilder, OutboundProxyConfig, OutboundProxyParseError, OutboundProxyProtocol,
    Socks4ProxyBuilder, Socks5Credentials, Socks5ProxyBuilder,
};

pub use config::builder;
#[cfg(feature = "engine")]
pub use icmp::{error as icmp_error, relay as icmp_relay};
#[cfg(feature = "krun")]
pub use netstack::backend;
#[cfg(feature = "core")]
pub use netstack::shared;
#[cfg(feature = "engine")]
pub use netstack::{device, frames::FrameChannel, poll as stack};
#[cfg(feature = "engine")]
pub use ports::publisher;
#[cfg(feature = "engine")]
pub use tcp::connection as conn;
#[cfg(feature = "engine")]
pub use udp::{fragments as udp_fragments, relay as udp_relay};
