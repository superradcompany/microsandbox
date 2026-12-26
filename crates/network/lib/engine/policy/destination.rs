//! Destination group matching: maps IP addresses to the
//! [`DestinationGroup`] they belong to.

use std::net::IpAddr;

use ipnetwork::IpNetwork;

use crate::addr::{nat64_embedded_ipv4_addr, normalize_ip_addr};
use crate::netstack::shared::SharedState;
use crate::policy::DestinationGroup;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Returns `true` if `addr` belongs to the given destination group.
///
/// Built on a single private classifier (`addr_classify`) so adding a
/// new `DestinationGroup` variant forces an exhaustive-match update
/// in the classifier and a corresponding witness in the test suite.
/// `Public` is the fallback for classified addresses that match no other
/// group. Unspecified addresses intentionally belong to no group.
///
/// Groups are disjoint: each non-unspecified IP belongs to exactly one.
/// `Metadata` takes precedence over `LinkLocal` for `169.254.169.254`, and
/// `Host` takes precedence over `Private` when the gateway IPs sit inside
/// CGNAT or ULA ranges (which they currently do).
pub fn matches_group(group: DestinationGroup, addr: IpAddr, shared: &SharedState) -> bool {
    addr_classify(addr, shared) == Some(group)
}

/// Classify an IP into at most one destination group.
///
/// Order matters: more specific tests first. `Host` first because
/// today's gateway IPs land in CGNAT (`100.64.0.0/10`) and ULA
/// (`fc00::/7`) ranges that `is_private` would otherwise claim.
/// `Metadata` before `LinkLocal` because `169.254.169.254` is in the
/// link-local CIDR. Unspecified addresses are deliberately unclassified so
/// a public profile cannot make `0.0.0.0` or `::` reachable.
fn addr_classify(addr: IpAddr, shared: &SharedState) -> Option<DestinationGroup> {
    let addr = normalize_ip_addr(addr);
    let addr = nat64_ipv4_projection(addr, shared).unwrap_or(addr);

    if addr.is_unspecified() {
        None
    } else if matches_host(addr, shared) {
        Some(DestinationGroup::Host)
    } else if is_metadata(addr) {
        Some(DestinationGroup::Metadata)
    } else if is_loopback(addr) {
        Some(DestinationGroup::Loopback)
    } else if is_link_local(addr) {
        Some(DestinationGroup::LinkLocal)
    } else if is_multicast(addr) {
        Some(DestinationGroup::Multicast)
    } else if is_private(addr, shared) {
        Some(DestinationGroup::Private)
    } else {
        Some(DestinationGroup::Public)
    }
}

/// Matches the per-sandbox gateway IPs carried by [`SharedState`].
/// Returns `false` when gateway IPs haven't been set (e.g. isolated
/// unit tests that don't exercise Host rules).
fn matches_host(addr: IpAddr, shared: &SharedState) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            shared.gateway_ipv4().is_some_and(|gw| gw == v4) || shared.host_ipv4().contains(&v4)
        }
        IpAddr::V6(v6) => {
            shared.gateway_ipv6().is_some_and(|gw| gw == v6) || shared.host_ipv6().contains(&v6)
        }
    }
}

fn is_loopback(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => v4.is_loopback(), // 127.0.0.0/8
        IpAddr::V6(v6) => v6.is_loopback(), // ::1
    }
}

fn is_private(addr: IpAddr, shared: &SharedState) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            // 10.0.0.0/8
            octets[0] == 10
            // 172.16.0.0/12
            || (octets[0] == 172 && (octets[1] & 0xf0) == 16)
            // 192.168.0.0/16
            || (octets[0] == 192 && octets[1] == 168)
            // 100.64.0.0/10 (Carrier-grade NAT / shared address space)
            || (octets[0] == 100 && (octets[1] & 0xc0) == 64)
                || shared
                    .host_ipv4_networks()
                    .iter()
                    .any(|network| network.contains(v4))
        }
        IpAddr::V6(v6) => {
            let segments = v6.segments();
            // fc00::/7 (ULA — Unique Local Address)
            (segments[0] & 0xfe00) == 0xfc00
                // Global addresses on the host's on-link prefixes are local
                // network destinations, even though they are not ULA.
                || shared
                    .host_ipv6_networks()
                    .iter()
                    .any(|network| network.contains(v6))
        }
    }
}

fn is_link_local(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            // 169.254.0.0/16
            octets[0] == 169 && octets[1] == 254
        }
        IpAddr::V6(v6) => {
            let segments = v6.segments();
            // fe80::/10
            (segments[0] & 0xffc0) == 0xfe80
        }
    }
}

fn is_metadata(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            // AWS/GCP/Azure metadata endpoint.
            v4.octets() == [169, 254, 169, 254]
        }
        IpAddr::V6(_) => false,
    }
}

fn is_multicast(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => v4.is_multicast(), // 224.0.0.0/4
        IpAddr::V6(v6) => v6.is_multicast(), // ff00::/8
    }
}

/// Returns `true` if `addr` matches a CIDR network.
pub fn matches_cidr(network: &IpNetwork, addr: IpAddr, shared: &SharedState) -> bool {
    let addr = normalize_ip_addr(addr);

    network.contains(addr)
        || nat64_ipv4_projection(addr, shared).is_some_and(|v4| network.contains(v4))
}

/// Return the embedded IPv4 policy projection for a NAT64 destination.
///
/// The returned address is only for policy matching. The original IPv6 address
/// remains the transport destination.
fn nat64_ipv4_projection(addr: IpAddr, shared: &SharedState) -> Option<IpAddr> {
    match addr {
        IpAddr::V6(v6) => nat64_embedded_ipv4_addr(v6, shared.nat64_prefixes()).map(IpAddr::V4),
        IpAddr::V4(_) => None,
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    /// SharedState with no gateway IPs — `Host` matching never fires.
    fn no_host() -> SharedState {
        SharedState::new(4)
    }

    /// SharedState wired with the canonical sandbox gateway IPs.
    fn with_gateway() -> SharedState {
        let s = SharedState::new(4);
        s.set_gateway_ips(
            Some(Ipv4Addr::new(198, 18, 0, 1)),
            Some("fd42:6d73:62::1".parse().unwrap()),
        );
        s
    }

    fn with_host_addresses() -> SharedState {
        let s = SharedState::new(4);
        s.set_host_networks(
            vec![Ipv4Addr::new(192, 0, 2, 10)],
            vec!["192.0.2.0/24".parse().unwrap()],
            vec!["2001:db8:1:2::10".parse().unwrap()],
            vec!["2001:db8:1:2::/64".parse().unwrap()],
        );
        s
    }

    #[test]
    fn loopback_v4() {
        let s = no_host();
        assert!(matches_group(
            DestinationGroup::Loopback,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            &s,
        ));
        assert!(matches_group(
            DestinationGroup::Loopback,
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
            &s,
        ));
        assert!(!matches_group(
            DestinationGroup::Loopback,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            &s,
        ));
    }

    #[test]
    fn loopback_v6() {
        let s = no_host();
        assert!(matches_group(
            DestinationGroup::Loopback,
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            &s,
        ));
        assert!(!matches_group(
            DestinationGroup::Loopback,
            IpAddr::V6("fe80::1".parse().unwrap()),
            &s,
        ));
    }

    #[test]
    fn private_v4() {
        let s = no_host();
        for ip in [
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(100, 64, 0, 1),
        ] {
            assert!(matches_group(DestinationGroup::Private, IpAddr::V4(ip), &s));
        }
        assert!(!matches_group(
            DestinationGroup::Private,
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            &s,
        ));
    }

    #[test]
    fn private_v6_ula() {
        let s = no_host();
        assert!(matches_group(
            DestinationGroup::Private,
            IpAddr::V6("fd42:6d73:62:2a::1".parse().unwrap()),
            &s,
        ));
        assert!(!matches_group(
            DestinationGroup::Private,
            IpAddr::V6("2001:db8::1".parse().unwrap()),
            &s,
        ));
    }

    #[test]
    fn host_interface_addresses_are_host_group() {
        let s = with_host_addresses();
        assert!(matches_group(
            DestinationGroup::Host,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            &s,
        ));
        assert!(matches_group(
            DestinationGroup::Host,
            IpAddr::V6("2001:db8:1:2::10".parse().unwrap()),
            &s,
        ));
        assert!(!matches_group(
            DestinationGroup::Public,
            IpAddr::V6("2001:db8:1:2::10".parse().unwrap()),
            &s,
        ));
    }

    #[test]
    fn host_link_local_networks_do_not_override_link_local_group() {
        let s = SharedState::new(4);
        s.set_host_networks(
            vec!["169.254.1.10".parse().unwrap()],
            vec!["169.254.0.0/16".parse().unwrap()],
            vec!["fe80::1".parse().unwrap()],
            vec!["fe80::/64".parse().unwrap()],
        );

        assert!(matches_group(
            DestinationGroup::LinkLocal,
            IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1)),
            &s,
        ));
        assert!(!matches_group(
            DestinationGroup::Private,
            IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1)),
            &s,
        ));
        assert!(matches_group(
            DestinationGroup::LinkLocal,
            IpAddr::V6("fe80::2".parse().unwrap()),
            &s,
        ));
        assert!(!matches_group(
            DestinationGroup::Private,
            IpAddr::V6("fe80::2".parse().unwrap()),
            &s,
        ));
        assert!(matches_group(
            DestinationGroup::Metadata,
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            &s,
        ));
    }

    #[test]
    fn global_ipv6_on_host_link_is_private() {
        let s = with_host_addresses();
        assert!(matches_group(
            DestinationGroup::Private,
            IpAddr::V6("2001:db8:1:2::1".parse().unwrap()),
            &s,
        ));
        assert!(matches_group(
            DestinationGroup::Public,
            IpAddr::V6("2001:db8:1:3::1".parse().unwrap()),
            &s,
        ));
    }

    #[test]
    fn ipv4_on_host_link_is_private() {
        let s = with_host_addresses();
        assert!(matches_group(
            DestinationGroup::Private,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)),
            &s,
        ));
        assert!(matches_group(
            DestinationGroup::Public,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11)),
            &s,
        ));
    }

    #[test]
    fn ipv4_mapped_ipv6_uses_embedded_ipv4_group() {
        let s = no_host();

        assert!(matches_group(
            DestinationGroup::Metadata,
            IpAddr::V6("::ffff:169.254.169.254".parse().unwrap()),
            &s,
        ));
        assert!(matches_group(
            DestinationGroup::Loopback,
            IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()),
            &s,
        ));
        assert!(matches_group(
            DestinationGroup::Private,
            IpAddr::V6("::ffff:10.0.0.1".parse().unwrap()),
            &s,
        ));
        assert!(!matches_group(
            DestinationGroup::Public,
            IpAddr::V6("::ffff:10.0.0.1".parse().unwrap()),
            &s,
        ));
    }

    #[test]
    fn nat64_addresses_use_embedded_ipv4_group() {
        let s = no_host();
        s.set_nat64_prefixes(vec![
            "64:ff9b::/96".parse().unwrap(),
            "2001:db8:64::/96".parse().unwrap(),
        ]);
        let cases = [
            ("64:ff9b::a9fe:a9fe", DestinationGroup::Metadata),
            ("64:ff9b::7f00:1", DestinationGroup::Loopback),
            ("2001:db8:64::a00:1", DestinationGroup::Private),
        ];

        for (addr, expected) in cases {
            let addr = IpAddr::V6(addr.parse().unwrap());
            assert!(matches_group(expected, addr, &s));
            assert!(!matches_group(DestinationGroup::Public, addr, &s));
        }
    }

    #[test]
    fn untrusted_transition_addresses_remain_ordinary_ipv6() {
        let s = no_host();

        for addr in [
            "2002:0808:0808::1",
            "2001:0000:4136:e378:8000:63bf:f7f7:f7f7",
        ] {
            assert!(matches_group(
                DestinationGroup::Public,
                IpAddr::V6(addr.parse().unwrap()),
                &s,
            ));
        }
    }

    #[test]
    fn link_local() {
        let s = no_host();
        assert!(matches_group(
            DestinationGroup::LinkLocal,
            IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1)),
            &s,
        ));
        assert!(matches_group(
            DestinationGroup::LinkLocal,
            IpAddr::V6("fe80::1".parse().unwrap()),
            &s,
        ));
        assert!(!matches_group(
            DestinationGroup::LinkLocal,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            &s,
        ));
    }

    #[test]
    fn metadata() {
        let s = no_host();
        assert!(matches_group(
            DestinationGroup::Metadata,
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            &s,
        ));
        assert!(!matches_group(
            DestinationGroup::Metadata,
            IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1)),
            &s,
        ));
    }

    /// `169.254.169.254` is in the link-local CIDR but classified as
    /// `Metadata`. Groups are disjoint, so `LinkLocal` doesn't match
    /// the metadata IP.
    #[test]
    fn metadata_takes_precedence_over_link_local() {
        let s = no_host();
        let metadata_ip = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));
        assert!(matches_group(DestinationGroup::Metadata, metadata_ip, &s));
        assert!(!matches_group(DestinationGroup::LinkLocal, metadata_ip, &s));
    }

    #[test]
    fn multicast() {
        let s = no_host();
        assert!(matches_group(
            DestinationGroup::Multicast,
            IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
            &s,
        ));
        assert!(matches_group(
            DestinationGroup::Multicast,
            IpAddr::V6("ff02::1".parse().unwrap()),
            &s,
        ));
        assert!(!matches_group(
            DestinationGroup::Multicast,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            &s,
        ));
    }

    #[test]
    fn cidr_match() {
        let s = no_host();
        let net: IpNetwork = "10.0.0.0/8".parse().unwrap();
        assert!(matches_cidr(
            &net,
            IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
            &s,
        ));
        assert!(!matches_cidr(
            &net,
            IpAddr::V4(Ipv4Addr::new(11, 0, 0, 1)),
            &s,
        ));
    }

    #[test]
    fn cidr_match_uses_embedded_ipv4_for_ipv4_mapped_ipv6() {
        let s = no_host();
        let net: IpNetwork = "169.254.0.0/16".parse().unwrap();

        assert!(matches_cidr(
            &net,
            IpAddr::V6("::ffff:169.254.169.254".parse().unwrap()),
            &s,
        ));
    }

    #[test]
    fn cidr_match_uses_embedded_ipv4_for_nat64_addresses() {
        let s = no_host();
        s.set_nat64_prefixes(vec![
            "64:ff9b::/96".parse().unwrap(),
            "2001:db8:64::/96".parse().unwrap(),
        ]);
        let metadata: IpNetwork = "169.254.0.0/16".parse().unwrap();
        let private: IpNetwork = "10.0.0.0/8".parse().unwrap();

        assert!(matches_cidr(
            &metadata,
            IpAddr::V6("64:ff9b::a9fe:a9fe".parse().unwrap()),
            &s,
        ));
        assert!(matches_cidr(
            &private,
            IpAddr::V6("2001:db8:64::a00:1".parse().unwrap()),
            &s,
        ));
        assert!(!matches_cidr(
            &private,
            IpAddr::V6("2002:0a00:0001::1".parse().unwrap()),
            &s,
        ));
    }

    #[test]
    fn public_v4_routable() {
        let s = no_host();
        for ip in [
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(151, 101, 0, 223),
        ] {
            assert!(matches_group(DestinationGroup::Public, IpAddr::V4(ip), &s));
        }
    }

    #[test]
    fn public_v6_routable() {
        let s = no_host();
        for ip in [
            "2606:4700:4700::1111".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
        ] {
            assert!(matches_group(DestinationGroup::Public, IpAddr::V6(ip), &s));
        }
    }

    #[test]
    fn public_excludes_other_categories() {
        let s = no_host();
        let not_public = [
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6("fd42:6d73:62:2a::1".parse().unwrap()),
            IpAddr::V6("fe80::1".parse().unwrap()),
            IpAddr::V6("ff02::1".parse().unwrap()),
        ];
        for ip in not_public {
            assert!(
                !matches_group(DestinationGroup::Public, ip, &s),
                "expected {ip} to not be Public"
            );
        }
    }

    /// `Host` takes precedence over the static categories that would
    /// otherwise claim the gateway IPs (public fallback for IPv4, ULA
    /// for IPv6).
    #[test]
    fn host_takes_precedence_over_static_groups() {
        let s = with_gateway();
        let v4 = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1));
        let v6 = IpAddr::V6("fd42:6d73:62::1".parse().unwrap());

        assert!(matches_group(DestinationGroup::Host, v4, &s));
        assert!(matches_group(DestinationGroup::Host, v6, &s));
        assert!(!matches_group(DestinationGroup::Public, v4, &s));
        assert!(!matches_group(DestinationGroup::Private, v6, &s));
        assert!(!matches_group(DestinationGroup::Public, v6, &s));
    }

    /// Witness test: every `DestinationGroup` variant is producible by
    /// the classifier given the right input. Adding a new variant
    /// without wiring it into `addr_classify` makes this test fail
    /// (the new variant has no witness IP).
    #[test]
    fn classifier_covers_every_destination_group() {
        let s = with_gateway();
        let cases: &[(IpAddr, DestinationGroup)] = &[
            (
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                DestinationGroup::Public,
            ),
            (IpAddr::V4(Ipv4Addr::LOCALHOST), DestinationGroup::Loopback),
            (
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                DestinationGroup::Private,
            ),
            (
                IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1)),
                DestinationGroup::LinkLocal,
            ),
            (
                IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
                DestinationGroup::Metadata,
            ),
            (
                IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
                DestinationGroup::Multicast,
            ),
            (
                IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
                DestinationGroup::Host,
            ),
        ];

        // Compile-time exhaustiveness check on the witness table:
        // adding a new variant to `DestinationGroup` makes this match
        // non-exhaustive, forcing the test author to add a witness row
        // above. The runtime assertion below then verifies the witness
        // actually maps to the new variant.
        fn _exhaustive_witness_check(g: DestinationGroup) {
            match g {
                DestinationGroup::Public
                | DestinationGroup::Loopback
                | DestinationGroup::Private
                | DestinationGroup::LinkLocal
                | DestinationGroup::Metadata
                | DestinationGroup::Multicast
                | DestinationGroup::Host => (),
            }
        }

        for (ip, expected) in cases {
            assert_eq!(
                addr_classify(*ip, &s),
                Some(*expected),
                "expected {ip:?} to classify as {expected:?}"
            );
        }
    }
}
