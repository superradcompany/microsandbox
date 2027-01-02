//! Windows default-route next-hop discovery via IP Helper.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::null;

use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{GetBestRoute2, MIB_IPFORWARD_ROW2};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IN_ADDR_0_0, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN,
    SOCKADDR_IN6, SOCKADDR_INET,
};

use super::NextHopProbe;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Resolve the host's best-route next hop for `target`.
#[cfg_attr(test, allow(dead_code))]
pub(super) fn default_route_next_hop(
    target: IpAddr,
    _interface_names: &[String],
    interface_index: Option<u32>,
) -> NextHopProbe {
    let Some(interface_index) = interface_index.filter(|index| *index != 0) else {
        return NextHopProbe::Known(None);
    };
    let destination = sockaddr(target);
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut best_source = SOCKADDR_INET::default();

    // SAFETY: all pointers stay live for the call; `InterfaceLuid` and `SourceAddress`
    // are null to select the route via `InterfaceIndex`, and `BestSourceAddress` is a
    // required non-null output pointer.
    let result = unsafe {
        GetBestRoute2(
            null(),
            interface_index,
            null(),
            &destination,
            0,
            &mut route,
            &mut best_source,
        )
    };
    if result == ERROR_NOT_FOUND {
        return NextHopProbe::Known(None);
    }
    if result != NO_ERROR {
        return NextHopProbe::Unavailable;
    }

    NextHopProbe::Known(next_hop(&route.NextHop))
}

#[cfg_attr(test, allow(dead_code))]
fn sockaddr(address: IpAddr) -> SOCKADDR_INET {
    match address {
        IpAddr::V4(ip) => {
            let [s_b1, s_b2, s_b3, s_b4] = ip.octets();
            SOCKADDR_INET {
                Ipv4: SOCKADDR_IN {
                    sin_family: AF_INET,
                    sin_addr: IN_ADDR {
                        S_un: IN_ADDR_0 {
                            S_un_b: IN_ADDR_0_0 {
                                s_b1,
                                s_b2,
                                s_b3,
                                s_b4,
                            },
                        },
                    },
                    ..Default::default()
                },
            }
        }
        IpAddr::V6(ip) => SOCKADDR_INET {
            Ipv6: SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: ip.octets() },
                },
                ..Default::default()
            },
        },
    }
}

#[cfg_attr(test, allow(dead_code))]
fn next_hop(sockaddr: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: `si_family` is the union's leading family tag.
    let address = match unsafe { sockaddr.si_family } {
        AF_INET => {
            // SAFETY: the family tag confirms the IPv4 member is active.
            let addr = unsafe { sockaddr.Ipv4.sin_addr.S_un.S_un_b };
            IpAddr::V4(Ipv4Addr::new(addr.s_b1, addr.s_b2, addr.s_b3, addr.s_b4))
        }
        AF_INET6 => {
            // SAFETY: the family tag confirms the IPv6 member is active.
            let bytes = unsafe { sockaddr.Ipv6.sin6_addr.u.Byte };
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
        _ => return None,
    };
    (!address.is_unspecified()).then_some(address)
}
