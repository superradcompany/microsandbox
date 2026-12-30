//! Linux default-route next-hop discovery from `/proc/net`.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const IPV4_ROUTE_PATH: &str = "/proc/net/route";
const IPV6_ROUTE_PATH: &str = "/proc/net/ipv6_route";
const RTF_UP: u32 = 0x0001;
const RTF_GATEWAY: u32 = 0x0002;
const DEFAULT_FLAGS: u32 = RTF_UP | RTF_GATEWAY;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Read the host's selected default next hop for `target`'s address family.
pub(super) fn default_route_next_hop(target: IpAddr) -> Option<IpAddr> {
    match target {
        IpAddr::V4(_) => default_ipv4_gateway(),
        IpAddr::V6(_) => default_ipv6_gateway(),
    }
}

fn default_ipv4_gateway() -> Option<IpAddr> {
    let contents = fs::read_to_string(IPV4_ROUTE_PATH).ok()?;
    parse_ipv4_default_gateway(&contents)
}

fn default_ipv6_gateway() -> Option<IpAddr> {
    let contents = fs::read_to_string(IPV6_ROUTE_PATH).ok()?;
    parse_ipv6_default_gateway(&contents)
}

pub(super) fn parse_ipv4_default_gateway(contents: &str) -> Option<IpAddr> {
    let mut best = None;
    for line in contents.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 7 {
            continue;
        }

        let Ok(destination) = u32::from_str_radix(fields[1], 16) else {
            continue;
        };
        if destination != 0 {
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
        let Ok(metric) = fields[6].parse::<u32>() else {
            continue;
        };

        consider_default(&mut best, metric, IpAddr::V4(gateway));
    }

    best.map(|(_, gateway)| gateway)
}

pub(super) fn parse_ipv6_default_gateway(contents: &str) -> Option<IpAddr> {
    let mut best = None;
    for line in contents.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 9 {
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
        let Ok(metric) = u32::from_str_radix(fields[5], 16) else {
            continue;
        };

        consider_default(&mut best, metric, IpAddr::V6(gateway));
    }

    best.map(|(_, gateway)| gateway)
}

/// Prefer the lowest metric, breaking ties on the gateway address so equal-metric
/// routes cannot make the fingerprint oscillate between probes.
fn consider_default(best: &mut Option<(u32, IpAddr)>, metric: u32, gateway: IpAddr) {
    let candidate = (metric, gateway);
    if best.is_none_or(|current| candidate < current) {
        *best = Some(candidate);
    }
}

/// Decode the little-endian hexadecimal IPv4 address used by `/proc/net/route`.
fn parse_ipv4_hex(hex: &str) -> Option<Ipv4Addr> {
    let raw = u32::from_str_radix(hex, 16).ok()?;
    Some(Ipv4Addr::from(raw.to_le_bytes()))
}

/// Decode the big-endian 32-hex-digit IPv6 address used by `/proc/net/ipv6_route`.
fn parse_ipv6_hex(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 {
        return None;
    }
    let raw = u128::from_str_radix(hex, 16).ok()?;
    Some(Ipv6Addr::from(raw))
}
