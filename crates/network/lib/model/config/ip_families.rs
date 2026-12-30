//! Resolve the IP families available to the guest and its published ports.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};

use super::PortProtocol;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// IPv4 and IPv6 availability for either host routing or guest addressing.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IpFamilies {
    /// IPv4 is available.
    pub ipv4: bool,
    /// IPv6 is available.
    pub ipv6: bool,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl IpFamilies {
    /// Probe the local routing table using documentation addresses. UDP connect
    /// does not send packets or wait for a response.
    pub fn host_routes() -> Self {
        Self {
            ipv4: UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
                .and_then(|socket| socket.connect((Ipv4Addr::new(192, 0, 2, 1), 443)))
                .is_ok(),
            ipv6: UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))
                .and_then(|socket| {
                    socket.connect((Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1), 443))
                })
                .is_ok(),
        }
    }

    /// Resolve guest families from host routes and explicit guest addresses.
    /// If neither supplies an address, published ports can supply private guest
    /// addresses. TCP can bridge families, while UDP needs the bind's family.
    pub fn for_guest(
        self,
        explicit: Self,
        ports: impl IntoIterator<Item = (IpAddr, PortProtocol)>,
    ) -> Self {
        let mut guest = Self {
            ipv4: self.ipv4 || explicit.ipv4,
            ipv6: self.ipv6 || explicit.ipv6,
        };
        if guest.ipv4 || guest.ipv6 {
            return guest;
        }

        for (bind, protocol) in ports {
            match (bind, protocol) {
                (_, PortProtocol::Tcp) | (IpAddr::V4(_), PortProtocol::Udp) => guest.ipv4 = true,
                (IpAddr::V6(_), PortProtocol::Udp) => guest.ipv6 = true,
            }
        }
        guest
    }

    /// The existing UDP publisher selects the guest family from the host bind.
    /// This includes mapped addresses, which bind through an IPv6 socket.
    pub fn supports_udp_bind(self, bind: IpAddr) -> bool {
        match bind {
            IpAddr::V4(_) => self.ipv4,
            IpAddr::V6(_) => self.ipv6,
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_uses_the_bind_family_and_only_provisions_addresses_without_routes() {
        let ipv4 = "127.0.0.1".parse().unwrap();
        let mapped = "::ffff:127.0.0.1".parse().unwrap();
        let ports = [(ipv4, PortProtocol::Udp), (mapped, PortProtocol::Udp)];
        let v4 = IpFamilies {
            ipv4: true,
            ipv6: false,
        };
        let v6 = IpFamilies {
            ipv4: false,
            ipv6: true,
        };
        let dual = IpFamilies {
            ipv4: true,
            ipv6: true,
        };
        let none = IpFamilies::default();

        for (routes, explicit, expected) in [
            (v4, none, v4),
            (v6, none, v6),
            (dual, none, dual),
            (v4, v6, dual),
            (none, v4, v4),
            (none, none, dual),
        ] {
            let guest = routes.for_guest(explicit, ports);
            assert_eq!(guest, expected);
            assert_eq!(guest.supports_udp_bind(ipv4), expected.ipv4);
            assert_eq!(guest.supports_udp_bind(mapped), expected.ipv6);
        }
    }
}
