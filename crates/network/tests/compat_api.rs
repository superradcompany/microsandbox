//! Downstream public Rust API compatibility compilation fixtures.

#![cfg(feature = "engine")]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use microsandbox_network::config::ConnectionLimit;
use microsandbox_network::icmp::relay::IcmpRelay;
use microsandbox_network::netstack::poll::{GatewayIps, PollLoopConfig};
use microsandbox_network::netstack::shared::SharedState;
use microsandbox_network::policy::NetworkPolicy;
use microsandbox_network::ports::{BoundPublishedPorts, PortPublisher};
use microsandbox_network::tcp::connection::{TcpAcceptMode, TcpConnectionTracker};
use smoltcp::iface::SocketSet;

#[test]
fn preserved_public_network_engine_signatures_compile() {
    // TcpConnectionTracker::create_tcp_socket retains its 4-argument public signature.
    let mut tracker = TcpConnectionTracker::new(None);
    let mut sockets = SocketSet::new(Vec::new());
    let src: SocketAddr = "10.0.0.2:40000".parse().unwrap();
    let dst: SocketAddr = "198.51.100.1:443".parse().unwrap();
    assert!(tracker.create_tcp_socket(src, dst, &mut sockets, TcpAcceptMode::AcceptImmediately));
}

#[tokio::test]
async fn preserved_public_publisher_and_icmp_signatures_compile() {
    let shared = Arc::new(SharedState::new(16));
    let handle = tokio::runtime::Handle::current();

    // PortPublisher::new retains its 9-argument public signature taking Arc<NetworkPolicy>.
    let _publisher = PortPublisher::new(
        BoundPublishedPorts::default(),
        Some(ConnectionLimit::Unlimited),
        Some(Ipv4Addr::new(100, 96, 0, 2)),
        None,
        [0x02, 0, 0, 0, 0, 1],
        [0x02, 0, 0, 0, 0, 2],
        Arc::new(NetworkPolicy::allow_all()),
        Arc::clone(&shared),
        &handle,
    );

    // IcmpRelay::relay_outbound_if_echo retains its 4-argument public signature taking &NetworkPolicy.
    let relay = IcmpRelay::new(shared, [0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2], handle);
    let config = PollLoopConfig {
        gateway_mac: [0x02, 0, 0, 0, 0, 1],
        guest_mac: [0x02, 0, 0, 0, 0, 2],
        gateway: GatewayIps {
            ipv4: Some(Ipv4Addr::new(100, 96, 0, 1)),
            ipv6: None,
        },
        guest_ipv4: Some(Ipv4Addr::new(100, 96, 0, 2)),
        guest_ipv6: None,
        mtu: 1500,
    };
    let policy = NetworkPolicy::allow_all();
    assert!(!relay.relay_outbound_if_echo(&[], &config, &policy, None));
}
