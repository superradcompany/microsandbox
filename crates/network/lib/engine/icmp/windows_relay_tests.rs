//! Exercise policy admission, overload, and native replies through the relay's frame API.

use std::sync::mpsc;

use smoltcp::wire::{Icmpv4Message, Icmpv6Message};

use super::*;
use crate::netstack::poll::GatewayIps;

#[test]
fn only_admitted_requests_reach_windows_and_return_their_own_frames() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_time()
        .build()
        .unwrap();
    let limit = super::super::windows::MAX_IN_FLIGHT;
    let shared = Arc::new(SharedState::new(limit + 1));
    let config = PollLoopConfig {
        gateway_mac: [2, 0, 0, 0, 0, 1],
        guest_mac: [2, 0, 0, 0, 0, 2],
        gateway: GatewayIps {
            ipv4: None,
            ipv6: None,
        },
        guest_ipv4: Some(Ipv4Addr::new(192, 0, 2, 2)),
        guest_ipv6: Some("2001:db8::2".parse().unwrap()),
        mtu: 1500,
    };
    let relay = IcmpRelay::new(
        shared.clone(),
        config.gateway_mac,
        config.guest_mac,
        runtime.handle().clone(),
    );
    let allow = NetworkPolicy::allow_all();
    let deny = NetworkPolicy::builder().default_deny().build().unwrap();
    let allow_handle = NetworkPolicyHandle::new(allow.clone());
    let deny_handle = NetworkPolicyHandle::new(deny.clone());

    // Hold the sole worker so submissions remain observable until we release it.
    // Dropping the sender also frees the worker if an assertion unwinds the test.
    let (release, wait) = mpsc::channel::<()>();
    runtime.spawn_blocking(move || {
        let _ = wait.recv();
    });
    let mut expected = Vec::new();
    for seq in 0..=limit as u16 {
        let ident = 0xaba0 + seq;
        let payload = [seq as u8, 0xff, 0, 0x12];
        let gmac = EthernetAddress(config.guest_mac);
        let hmac = EthernetAddress(config.gateway_mac);
        let (request, reply) = if seq % 2 == 0 {
            let guest = config.guest_ipv4.unwrap();
            let target = Ipv4Addr::LOCALHOST;
            let mut request =
                construct_icmpv4_echo_reply(guest, target, ident, seq, &payload, gmac, hmac);
            let mut packet =
                Icmpv4Packet::new_unchecked(&mut request[ETH_HDR_LEN + IPV4_HDR_LEN..]);
            packet.set_msg_type(Icmpv4Message::EchoRequest);
            packet.fill_checksum();
            (
                request,
                construct_icmpv4_echo_reply(target, guest, ident, seq, &payload, hmac, gmac),
            )
        } else {
            let guest = config.guest_ipv6.unwrap();
            let target = Ipv6Addr::LOCALHOST;
            let mut request =
                construct_icmpv6_echo_reply(guest, target, ident, seq, &payload, gmac, hmac);
            let mut packet =
                Icmpv6Packet::new_unchecked(&mut request[ETH_HDR_LEN + IPV6_HDR_LEN..]);
            packet.set_msg_type(Icmpv6Message::EchoRequest);
            packet.fill_checksum(&guest, &target);
            (
                request,
                construct_icmpv6_echo_reply(target, guest, ident, seq, &payload, hmac, gmac),
            )
        };

        let slots = relay.echo_slots.available_permits();
        assert!(relay.relay_outbound_if_echo(&request, &config, &allow_handle, Some(&deny)));
        assert!(relay.relay_outbound_if_echo(&request, &config, &deny_handle, Some(&allow)));
        assert_eq!(relay.echo_slots.available_permits(), slots);
        assert!(relay.relay_outbound_if_echo(&request, &config, &allow_handle, Some(&allow)));
        assert_eq!(
            relay.echo_slots.available_permits(),
            slots.saturating_sub(1)
        );
        if slots > 0 {
            expected.push(reply);
        }
    }

    drop(release);
    runtime.block_on(async {
        let _all_done = tokio::time::timeout(
            ECHO_TIMEOUT * 2,
            relay.echo_slots.acquire_many(limit as u32),
        )
        .await
        .unwrap()
        .unwrap();
    });
    let mut actual: Vec<_> = std::iter::from_fn(|| shared.rx_ring.pop()).collect();
    actual.sort();
    expected.sort();
    assert_eq!(actual, expected);
}
