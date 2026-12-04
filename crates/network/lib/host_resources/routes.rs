//! Host route discovery used by direct launches and captured by the supervisor for prepared ones.

use if_addrs::{IfAddr, get_if_addrs};
use ipnetwork::{Ipv4Network, Ipv6Network};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr, UdpSocket};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Boot-local topology for address selection and the existing host-address policy.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostRoutes {
    pub(crate) ipv4: bool,
    pub(crate) ipv6: bool,
    pub(crate) host_ipv4: Vec<Ipv4Addr>,
    pub(crate) host_ipv4_networks: Vec<Ipv4Network>,
    pub(crate) host_ipv6: Vec<Ipv6Addr>,
    pub(crate) host_ipv6_networks: Vec<Ipv6Network>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl HostRoutes {
    pub(crate) fn detect() -> Self {
        let mut routes = Self {
            ipv4: host_has_ipv4_route(),
            ipv6: host_has_ipv6_route(),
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

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Returns true if the host kernel can select an IPv4 route.
///
/// `UdpSocket::connect` performs a local routing-table lookup against the
/// TEST-NET-1 (`192.0.2.1`) address; it does not send packets or wait on
/// the network.
fn host_has_ipv4_route() -> bool {
    UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .and_then(|socket| socket.connect((Ipv4Addr::new(192, 0, 2, 1), 443)))
        .is_ok()
}

/// Returns true if the host kernel can select an IPv6 route. Probes a
/// `2001:db8::/32` documentation address via `UdpSocket::connect` (no packet
/// is sent).
fn host_has_ipv6_route() -> bool {
    UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))
        .and_then(|socket| socket.connect((Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1), 443)))
        .is_ok()
}
