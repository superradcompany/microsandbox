//! DNS-over-UDP proxy: drain queries from the interceptor channel,
//! route each through the shared [`DnsForwarder`], and inject responses
//! back into the guest RX ring.
//!
//! Mirrors [`super::tcp`] for the connectionless side. The interceptor
//! ([`crate::dns::interceptor::DnsInterceptor`]) handles smoltcp UDP
//! socket I/O and packet metadata; this module is the per-query
//! forwarding loop. Per-query parallelism is via `tokio::spawn` so a
//! slow upstream doesn't head-of-line block other in-flight queries.
//!
//! [`DnsForwarder`]: super::super::forwarder::DnsForwarder

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use smoltcp::wire::{EthernetAddress, IpEndpoint};
use tokio::sync::mpsc;

use super::super::common::transport::Transport;
use super::super::forwarder::{DnsForwarder, DnsForwarderHandle};
use super::super::interceptor::DnsQuery;
use crate::netstack::shared::SharedState;
use crate::udp::relay::construct_udp_response_frames;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// DNS port.
const DNS_PORT: u16 = 53;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// DNS-over-UDP proxy. Drains [`DnsQuery`] records the interceptor
/// pushed onto `query_rx`, dispatches each through the shared
/// forwarder, and injects response frames directly into the guest RX ring.
pub(crate) struct UdpProxy {
    /// Queries pushed by the interceptor's smoltcp read loop.
    query_rx: mpsc::Receiver<DnsQuery>,
    /// Handle that resolves to the shared forwarder used by every inner query.
    forwarder: DnsForwarderHandle,
    /// Shared rings and wake handles for guest delivery.
    shared: Arc<SharedState>,
    /// Source MAC on synthesized response frames.
    gateway_mac: EthernetAddress,
    /// Destination MAC on synthesized response frames.
    guest_mac: EthernetAddress,
    mtu: usize,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl UdpProxy {
    /// Build a DNS-over-UDP proxy bound to the interceptor's channel pair.
    pub(crate) fn new(
        query_rx: mpsc::Receiver<DnsQuery>,
        forwarder: DnsForwarderHandle,
        shared: Arc<SharedState>,
        gateway_mac: [u8; 6],
        guest_mac: [u8; 6],
        mtu: usize,
    ) -> Self {
        Self {
            query_rx,
            forwarder,
            shared,
            gateway_mac: EthernetAddress(gateway_mac),
            guest_mac: EthernetAddress(guest_mac),
            mtu,
        }
    }

    /// Drive the per-query dispatch loop. Consumes `self`: the channels
    /// are owned by this task for its lifetime.
    pub(crate) async fn run(self) {
        let Self {
            mut query_rx,
            forwarder,
            shared,
            gateway_mac,
            guest_mac,
            mtu,
        } = self;

        let Some(forwarder) = DnsForwarder::wait(forwarder).await else {
            tracing::debug!("dns/udp: upstream forwarder unavailable; UDP queries will be dropped");
            return;
        };

        while let Some(query) = query_rx.recv().await {
            let shared = shared.clone();
            let forwarder = forwarder.clone();
            // Two views of the same address: smoltcp's IpAddress for
            // the outgoing source-IP stamp on the response, and std's
            // IpAddr for the forwarder's policy lookup.
            let original_dst_smoltcp = query.original_dst;
            let original_dst = original_dst_smoltcp.map(smoltcp_ip_to_std);

            tokio::spawn(async move {
                let Some(data) = forwarder
                    .forward(&query.data, original_dst, Transport::Udp, None)
                    .await
                else {
                    return;
                };
                inject_dns_response(
                    query.source,
                    original_dst_smoltcp,
                    &data,
                    shared,
                    gateway_mac,
                    guest_mac,
                    mtu,
                );
            });
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions: Internal
//--------------------------------------------------------------------------------------------------

/// Convert smoltcp's `IpAddress` to std's `IpAddr`. smoltcp 0.13 aliases
/// its `Ipv4Address` / `Ipv6Address` to `core::net::Ipv{4,6}Addr`, so
/// this is a thin variant unwrap.
fn smoltcp_ip_to_std(addr: smoltcp::wire::IpAddress) -> IpAddr {
    match addr {
        smoltcp::wire::IpAddress::Ipv4(a) => IpAddr::V4(a),
        smoltcp::wire::IpAddress::Ipv6(a) => IpAddr::V6(a),
    }
}

fn smoltcp_endpoint_to_std(endpoint: IpEndpoint) -> SocketAddr {
    SocketAddr::new(smoltcp_ip_to_std(endpoint.addr), endpoint.port)
}

fn inject_dns_response(
    response_dest: IpEndpoint,
    response_source: Option<smoltcp::wire::IpAddress>,
    payload: &[u8],
    shared: Arc<SharedState>,
    gateway_mac: EthernetAddress,
    guest_mac: EthernetAddress,
    mtu: usize,
) {
    let Some(response_source) = response_source else {
        tracing::debug!("dns/udp: response dropped because original destination is missing");
        return;
    };

    let response_source = SocketAddr::new(smoltcp_ip_to_std(response_source), DNS_PORT);
    let response_dest = smoltcp_endpoint_to_std(response_dest);

    let Some(frames) = construct_udp_response_frames(
        response_source,
        response_dest,
        payload,
        gateway_mac,
        guest_mac,
        mtu,
    ) else {
        tracing::debug!("dns/udp: response dropped because address families differ");
        return;
    };

    for frame in frames {
        if !shared.push_rx_frame_and_wake(frame) {
            tracing::debug!("dns/udp: response dropped because rx_ring is full");
            break;
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use smoltcp::wire::EthernetFrame;

    use super::*;
    use crate::udp::fragments::Ipv6UdpFragmentReassembler;
    use crate::udp::relay::extract_udp_payload;

    #[test]
    fn smoltcp_ip_to_std_v4_round_trip() {
        let smoltcp = smoltcp::wire::IpAddress::Ipv4(Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(
            smoltcp_ip_to_std(smoltcp),
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))
        );
    }

    #[test]
    fn smoltcp_ip_to_std_v6_round_trip() {
        let smoltcp = smoltcp::wire::IpAddress::Ipv6("fd42::1".parse().unwrap());
        assert_eq!(
            smoltcp_ip_to_std(smoltcp),
            IpAddr::V6("fd42::1".parse::<Ipv6Addr>().unwrap())
        );
    }

    #[test]
    fn smoltcp_endpoint_to_std_preserves_port() {
        let endpoint = IpEndpoint {
            addr: smoltcp::wire::IpAddress::Ipv4(Ipv4Addr::new(10, 0, 0, 2)),
            port: 4242,
        };

        assert_eq!(
            smoltcp_endpoint_to_std(endpoint),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 4242)
        );
    }

    #[test]
    fn injected_dns_response_counts_rx_bytes() {
        let shared = Arc::new(SharedState::new(4));
        let dest = IpEndpoint {
            addr: smoltcp::wire::IpAddress::Ipv4(Ipv4Addr::new(172, 16, 0, 2)),
            port: 49152,
        };

        inject_dns_response(
            dest,
            Some(smoltcp::wire::IpAddress::Ipv4(Ipv4Addr::new(8, 8, 8, 8))),
            b"dns-payload",
            shared.clone(),
            EthernetAddress([0x02, 0, 0, 0, 0, 1]),
            EthernetAddress([0x02, 0, 0, 0, 0, 2]),
            1500,
        );

        let frame = shared.rx_ring.pop().expect("DNS response frame");
        assert_eq!(shared.rx_bytes(), frame.len() as u64);
    }

    #[test]
    fn injected_dns_response_larger_than_the_guest_mtu_is_fragmented() {
        let shared = Arc::new(SharedState::new(8));
        let resolver: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let guest: Ipv6Addr = "fd42:6d73:62::2".parse().unwrap();
        let dest = IpEndpoint {
            addr: smoltcp::wire::IpAddress::Ipv6(guest),
            port: 49152,
        };
        let response = vec![b'r'; 3000];

        inject_dns_response(
            dest,
            Some(smoltcp::wire::IpAddress::Ipv6(resolver)),
            &response,
            shared.clone(),
            EthernetAddress([0x02, 0, 0, 0, 0, 1]),
            EthernetAddress([0x02, 0, 0, 0, 0, 2]),
            1500,
        );

        let max_frame_len = EthernetFrame::<&[u8]>::header_len() + 1500;
        let mut reassembler = Ipv6UdpFragmentReassembler::new();
        let mut datagram = None;
        while let Some(frame) = shared.rx_ring.pop() {
            assert!(
                frame.len() <= max_frame_len,
                "a {}-byte frame does not fit the guest MTU",
                frame.len()
            );
            datagram = reassembler.push(&frame);
        }

        let datagram = datagram.expect("the fragments reassemble into one datagram");
        assert_eq!(
            datagram.src,
            SocketAddr::new(IpAddr::V6(resolver), DNS_PORT)
        );
        assert_eq!(datagram.dst, SocketAddr::new(IpAddr::V6(guest), 49152));
        assert_eq!(
            extract_udp_payload(&datagram.frame),
            Some(response.as_slice())
        );
    }
}
