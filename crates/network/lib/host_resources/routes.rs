//! Host route discovery used by direct launches and captured by the supervisor for prepared ones.

use std::net::{Ipv4Addr, Ipv6Addr};

use if_addrs::{IfAddr, get_if_addrs};
use ipnetwork::{Ipv4Network, Ipv6Network};
use serde::{Deserialize, Serialize};

use crate::config::IpFamilies;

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
