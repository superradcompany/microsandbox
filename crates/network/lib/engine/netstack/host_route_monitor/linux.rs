//! Linux default-route next-hop discovery from `/proc/net`.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::NextHopProbe;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

#[cfg_attr(test, allow(dead_code))]
const IPV4_ROUTE_PATH: &str = "/proc/net/route";
#[cfg_attr(test, allow(dead_code))]
const IPV6_ROUTE_PATH: &str = "/proc/net/ipv6_route";
const RTF_UP: u32 = 0x0001;
const RTF_GATEWAY: u32 = 0x0002;
const DEFAULT_FLAGS: u32 = RTF_UP | RTF_GATEWAY;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Read the host's selected default next hop for `target`'s address family.
#[cfg_attr(test, allow(dead_code))]
pub(super) fn default_route_next_hop(
    target: IpAddr,
    interface_names: &[String],
    _interface_index: Option<u32>,
) -> NextHopProbe {
    let path = match target {
        IpAddr::V4(_) => IPV4_ROUTE_PATH,
        IpAddr::V6(_) => IPV6_ROUTE_PATH,
    };
    default_route_next_hop_from(path, target, interface_names)
}

fn default_route_next_hop_from(
    path: &str,
    target: IpAddr,
    interface_names: &[String],
) -> NextHopProbe {
    let Ok(contents) = fs::read_to_string(path) else {
        return NextHopProbe::Unavailable;
    };
    NextHopProbe::Known(match target {
        IpAddr::V4(_) => parse_ipv4_default_gateway(&contents, interface_names),
        IpAddr::V6(_) => parse_ipv6_default_gateway(&contents, interface_names),
    })
}

pub(super) fn parse_ipv4_default_gateway(
    contents: &str,
    interface_names: &[String],
) -> Option<IpAddr> {
    let mut best = None;
    for line in contents.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 || !interface_selected(fields[0], interface_names) {
            continue;
        }

        let Ok(destination) = u32::from_str_radix(fields[1], 16) else {
            continue;
        };
        if destination != 0 {
            continue;
        }

        let Ok(mask) = u32::from_str_radix(fields[7], 16) else {
            continue;
        };
        if mask != 0 {
            continue;
        }

        let Ok(flags) = u32::from_str_radix(fields[3], 16) else {
            continue;
        };
        if flags & DEFAULT_FLAGS != DEFAULT_FLAGS {
            continue;
        }

        let Some(gateway) = parse_ipv4_hex(fields[2]) else {
            continue;
        };
        if gateway.is_unspecified() {
            continue;
        }
        let Ok(metric) = fields[6].parse::<u32>() else {
            continue;
        };

        consider_default(&mut best, metric, IpAddr::V4(gateway));
    }

    best.map(|(_, gateway)| gateway)
}

pub(super) fn parse_ipv6_default_gateway(
    contents: &str,
    interface_names: &[String],
) -> Option<IpAddr> {
    let mut best = None;
    for line in contents.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 || !interface_selected(fields[9], interface_names) {
            continue;
        }

        let Some(destination) = parse_ipv6_hex(fields[0]) else {
            continue;
        };
        if !destination.is_unspecified() {
            continue;
        }

        let Ok(prefix_len) = u32::from_str_radix(fields[1], 16) else {
            continue;
        };
        if prefix_len != 0 {
            continue;
        }

        let Ok(flags) = u32::from_str_radix(fields[8], 16) else {
            continue;
        };
        if flags & DEFAULT_FLAGS != DEFAULT_FLAGS {
            continue;
        }

        let Some(gateway) = parse_ipv6_hex(fields[4]) else {
            continue;
        };
        if gateway.is_unspecified() {
            continue;
        }
        let Ok(metric) = u32::from_str_radix(fields[5], 16) else {
            continue;
        };

        consider_default(&mut best, metric, IpAddr::V6(gateway));
    }

    best.map(|(_, gateway)| gateway)
}

fn interface_selected(interface: &str, interface_names: &[String]) -> bool {
    interface_names.is_empty() || interface_names.iter().any(|name| name == interface)
}

/// Prefer the lowest metric, preserving kernel row order when metrics tie.
fn consider_default(best: &mut Option<(u32, IpAddr)>, metric: u32, gateway: IpAddr) {
    if best.is_none_or(|(best_metric, _)| metric < best_metric) {
        *best = Some((metric, gateway));
    }
}

/// Decode the host-endian hexadecimal IPv4 address used by `/proc/net/route`.
fn parse_ipv4_hex(hex: &str) -> Option<Ipv4Addr> {
    let raw = u32::from_str_radix(hex, 16).ok()?;
    Some(Ipv4Addr::from(raw.to_ne_bytes()))
}

/// Decode the big-endian 32-hex-digit IPv6 address used by `/proc/net/ipv6_route`.
fn parse_ipv6_hex(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 {
        return None;
    }
    let raw = u128::from_str_radix(hex, 16).ok()?;
    Some(Ipv6Addr::from(raw))
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_route_file_is_unavailable() {
        assert_eq!(
            default_route_next_hop_from(
                "/nonexistent/microsandbox-route-file",
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                &[],
            ),
            NextHopProbe::Unavailable
        );
    }
}
