//! A running sandbox's network policy, changed live through the real network engine.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{HostRoutes, SmoltcpNetwork, test_support::GuestDevice};
use crate::config::{EnvNetworkSecretResolver, NetworkConfig};
use crate::netstack::shared::ResolvedHostnameFamily;
use crate::policy::NetworkPolicy;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// The guest side of a sandbox's network: its own TCP/IP stack on the virtio-net backend.
struct Guest {
    device: GuestDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    gateway: Ipv4Addr,
    started: std::time::Instant,
    next_port: u16,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Guest {
    fn attach(network: &mut SmoltcpNetwork) -> Self {
        let bootstrap = network.guest_bootstrap_network();
        let ipv4 = bootstrap.ipv4.expect("an IPv4 guest address");
        let mut device = GuestDevice(network.take_backend());
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ethernet(EthernetAddress(bootstrap.mac))),
            &mut device,
            Instant::from_millis(0),
        );
        iface.update_ip_addrs(|ips| {
            ips.push(IpCidr::new(ipv4.address.into(), ipv4.prefix_len))
                .unwrap();
        });
        iface
            .routes_mut()
            .add_default_ipv4_route(ipv4.gateway)
            .unwrap();
        Self {
            device,
            iface,
            sockets: SocketSet::new(vec![]),
            gateway: ipv4.gateway,
            started: std::time::Instant::now(),
            next_port: 49152,
        }
    }

    /// A new TCP connection from the guest to the host's `port`, once established.
    async fn open_to_host(&mut self, port: u16) -> Option<SocketHandle> {
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 1024]),
            tcp::SocketBuffer::new(vec![0; 1024]),
        );
        socket
            .connect(
                self.iface.context(),
                (IpAddress::from(self.gateway), port),
                self.next_port,
            )
            .unwrap();
        self.next_port += 1;
        let handle = self.sockets.add(socket);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let now = Instant::from_millis(self.started.elapsed().as_millis() as i64);
            self.iface.poll(now, &mut self.device, &mut self.sockets);
            match self.sockets.get::<tcp::Socket>(handle).state() {
                tcp::State::Established => return Some(handle),
                tcp::State::Closed | tcp::State::TimeWait => return None,
                _ if tokio::time::Instant::now() >= deadline => return None,
                _ => tokio::time::sleep(Duration::from_millis(1)).await,
            }
        }
    }

    /// Write `data` on an established connection and poll until it has left the guest.
    async fn send(&mut self, handle: SocketHandle, data: &[u8]) {
        self.sockets
            .get_mut::<tcp::Socket>(handle)
            .send_slice(data)
            .unwrap();
        for _ in 0..500 {
            let now = Instant::from_millis(self.started.elapsed().as_millis() as i64);
            self.iface.poll(now, &mut self.device, &mut self.sockets);
            if self.sockets.get::<tcp::Socket>(handle).send_queue() == 0
                || !self.sockets.get::<tcp::Socket>(handle).is_active()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        panic!("the guest could not send its data");
    }

    async fn wait_for_banner(&mut self, handle: SocketHandle) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let mut received = Vec::new();
        loop {
            self.state(handle);
            let socket = self.sockets.get_mut::<tcp::Socket>(handle);
            if socket.can_recv() {
                socket
                    .recv(|bytes| {
                        received.extend_from_slice(bytes);
                        (bytes.len(), ())
                    })
                    .unwrap();
            }
            if received.len() >= 2 {
                assert_eq!(received, b"ok");
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "host banner never arrived"
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    async fn dns_query(&mut self, handle: SocketHandle, name: &str) -> ResponseCode {
        let mut query = Message::new(42, MessageType::Query, OpCode::Query);
        query.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
        let payload = query.to_vec().unwrap();
        let mut frame = (payload.len() as u16).to_be_bytes().to_vec();
        frame.extend(payload);
        self.send(handle, &frame).await;
        let mut response = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            self.state(handle);
            let socket = self.sockets.get_mut::<tcp::Socket>(handle);
            while socket.can_recv() {
                socket
                    .recv(|bytes| {
                        response.extend_from_slice(bytes);
                        (bytes.len(), ())
                    })
                    .unwrap();
            }
            if response.len() >= 2 {
                let len = u16::from_be_bytes([response[0], response[1]]) as usize;
                if response.len() >= len + 2 {
                    return Message::from_vec(&response[2..2 + len])
                        .unwrap()
                        .metadata
                        .response_code;
                }
            }
            assert!(
                socket.is_active(),
                "DNS connection closed instead of answering the query"
            );
            assert!(
                tokio::time::Instant::now() < deadline,
                "DNS query timed out"
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    fn state(&mut self, handle: SocketHandle) -> tcp::State {
        let now = Instant::from_millis(self.started.elapsed().as_millis() as i64);
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        self.sockets.get::<tcp::Socket>(handle).state()
    }

    /// Whether the network ends this established connection within a few seconds.
    async fn ends(&mut self, handle: SocketHandle) -> bool {
        self.ended(&[handle]).await[0]
    }

    /// For each of these established connections, whether the network ends it within a few
    /// seconds.
    async fn ended(&mut self, handles: &[SocketHandle]) -> Vec<bool> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let now = Instant::from_millis(self.started.elapsed().as_millis() as i64);
            self.iface.poll(now, &mut self.device, &mut self.sockets);
            let ended: Vec<bool> = handles
                .iter()
                .map(|&handle| {
                    self.sockets.get::<tcp::Socket>(handle).state() != tcp::State::Established
                })
                .collect();
            if ended.iter().all(|&ended| ended) || tokio::time::Instant::now() >= deadline {
                return ended;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Build a real TLS first flight for hostname inspection.
fn build_client_hello(hostname: &str) -> Vec<u8> {
    let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(hostname.to_owned()).unwrap();
    let mut client = rustls::ClientConnection::new(std::sync::Arc::new(config), name).unwrap();
    let mut bytes = Vec::new();
    client.write_tls(&mut bytes).unwrap();
    bytes
}

async fn host_service() -> u16 {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = stream.write_all(b"ok").await;
                tokio::time::sleep(Duration::from_secs(30)).await;
            });
        }
    });
    port
}

fn running_network(policy: NetworkPolicy) -> SmoltcpNetwork {
    let mut config = NetworkConfig::default();
    config.tls.enabled = false;
    config.policy = policy;
    SmoltcpNetwork::build(
        config.resolve(&EnvNetworkSecretResolver).unwrap(),
        7,
        microsandbox_types::DeploymentProfile::SingleTenant,
        &crate::config::MultiTenantConfig::default(),
        HostRoutes {
            ipv4: true,
            ipv6: false,
            host_ipv4: Vec::new(),
            host_ipv4_networks: Vec::new(),
            host_ipv6: Vec::new(),
            host_ipv6_networks: Vec::new(),
        },
    )
    .unwrap()
}

/// Opens one connection under `allow_all()` for each server name in `presented`, which it
/// sends in a ClientHello, then replaces the policy with `narrowed`. Only `example.com`
/// resolves to the address the guest dials, so every other name is judged by the server name
/// the connection recorded and never by the DNS cache. Returns the names whose connection the
/// new policy ended.
async fn ended_by_narrowing(presented: &[&str], narrowed: NetworkPolicy) -> Vec<String> {
    let port = host_service().await;
    let mut network = running_network(NetworkPolicy::allow_all());
    let policy = network.network_policy_handle();
    let mut guest = Guest::attach(&mut network);
    network.start(tokio::runtime::Handle::current()).unwrap();

    let mut opened = Vec::new();
    for name in presented {
        network.shared.cache_resolved_hostname(
            "example.com",
            ResolvedHostnameFamily::Ipv4,
            [IpAddr::V4(guest.gateway)],
            Duration::from_secs(1),
        );
        let handle = guest
            .open_to_host(port)
            .await
            .expect("the open policy refused it");
        guest.send(handle, &build_client_hello(name)).await;
        opened.push(handle);
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        !network
            .shared
            .any_resolved_hostname(guest.gateway.into(), |_| true)
    );
    policy.replace(narrowed);

    let ended = guest.ended(&opened).await;

    presented
        .iter()
        .zip(ended)
        .filter(|(_, ended)| *ended)
        .map(|(name, _)| name.to_string())
        .collect()
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admitted_connection_keeps_its_dns_evidence_after_expiry() {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let request = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        for _ in 0..2 {
            let mut bytes = vec![0; request.len()];
            stream
                .read_exact(&mut bytes[..request.len()])
                .await
                .unwrap();
            assert_eq!(&bytes[..request.len()], request);
            stream.write_all(b"ok").await.unwrap();
        }
        stream
    });
    let mut network = running_network(NetworkPolicy::allow_all());
    let policy = network.network_policy_handle();
    let mut guest = Guest::attach(&mut network);
    let addr = IpAddr::V4(guest.gateway);
    network.shared.cache_resolved_hostname(
        "example.com",
        ResolvedHostnameFamily::Ipv4,
        [addr],
        Duration::from_secs(1),
    );
    network.start(tokio::runtime::Handle::current()).unwrap();
    let handle = guest.open_to_host(port).await.unwrap();
    guest.send(handle, request).await;
    guest.wait_for_banner(handle).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!network.shared.any_resolved_hostname(addr, |_| true));
    policy.replace(
        NetworkPolicy::builder()
            .default_deny()
            .egress(|e| e.allow_domains(["example.com"]))
            .build()
            .unwrap(),
    );
    guest.send(handle, request).await;
    guest.wait_for_banner(handle).await;
    let _stream = server.await.unwrap();
    assert!(!guest.ends(handle).await);
    policy.replace(NetworkPolicy::none());
    assert!(guest.ends(handle).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_the_policy_ends_a_connection_it_now_denies() {
    let port = host_service().await;
    let mut network = running_network(NetworkPolicy::allow_all());
    let policy = network.network_policy_handle();
    let mut guest = Guest::attach(&mut network);
    network.start(tokio::runtime::Handle::current()).unwrap();

    let open = guest
        .open_to_host(port)
        .await
        .expect("the open policy refused it");
    guest.wait_for_banner(open).await;
    policy.replace(NetworkPolicy::none());
    assert!(
        guest.ends(open).await,
        "a connection the new policy denies stayed open"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn narrowing_leaves_open_a_connection_the_new_policy_still_allows() {
    let (kept_port, ended_port) = (host_service().await, host_service().await);
    let mut network = running_network(NetworkPolicy::allow_all());
    let policy = network.network_policy_handle();
    let mut guest = Guest::attach(&mut network);
    network.start(tokio::runtime::Handle::current()).unwrap();

    let kept = guest.open_to_host(kept_port).await.expect("refused");
    let ended = guest.open_to_host(ended_port).await.expect("refused");
    policy.replace(
        NetworkPolicy::builder()
            .default_deny()
            .egress(|e| e.tcp().port(kept_port).allow_host())
            .build()
            .unwrap(),
    );
    assert!(guest.ends(ended).await, "the denied connection stayed open");
    assert_eq!(
        guest.state(kept),
        tcp::State::Established,
        "narrowing ended a connection the new policy still allows"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hostname_denied_after_a_tls_connection_opened_ends_it() {
    let presented = ["blocked.test", "BLOCKED.test", "blocked.test."];

    let ended = ended_by_narrowing(
        &presented,
        NetworkPolicy::builder()
            .default_allow()
            .egress(|e| e.deny_domains(["blocked.test"]))
            .build()
            .unwrap(),
    )
    .await;

    assert_eq!(
        ended, presented,
        "a connection to a host the new policy denies by name stayed open"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn narrowing_keeps_a_tls_connection_whose_hostname_the_new_policy_allows() {
    let presented = ["example.com", "EXAMPLE.com", "example.com.", "blocked.test"];

    let ended = ended_by_narrowing(
        &presented,
        NetworkPolicy::builder()
            .default_deny()
            .egress(|e| e.allow_domains(["example.com"]))
            .build()
            .unwrap(),
    )
    .await;

    assert_eq!(
        ended,
        ["blocked.test"],
        "narrowing to allow only example.com ended the wrong connections"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hostname_discovered_after_the_policy_changes_is_revoked() {
    let port = host_service().await;
    let mut network = running_network(NetworkPolicy::allow_all());
    let policy = network.network_policy_handle();
    let mut guest = Guest::attach(&mut network);
    network.start(tokio::runtime::Handle::current()).unwrap();

    let open = guest
        .open_to_host(port)
        .await
        .expect("the open policy refused it");
    let hello = build_client_hello("blocked.test");
    guest.send(open, &hello[..10]).await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    assert_eq!(
        guest.state(open),
        tcp::State::Established,
        "the connection ended before the policy changed"
    );
    policy.replace(
        NetworkPolicy::builder()
            .default_allow()
            .egress(|e| e.deny_domains(["blocked.test"]))
            .build()
            .unwrap(),
    );

    // Let the update be observed before revealing the denied server name.
    tokio::time::sleep(Duration::from_millis(100)).await;
    guest.send(open, &hello[10..]).await;
    assert!(
        guest.ends(open).await,
        "a connection whose ClientHello arrived in two segments stayed open after its name \
         was denied"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn intercepted_tcp_dns_keeps_its_connection_and_checks_each_query() {
    let initial = NetworkPolicy::builder()
        .default_allow()
        .egress(|e| e.deny_domains(["already-blocked.test"]))
        .build()
        .unwrap();
    let mut config = NetworkConfig {
        policy: initial,
        ..Default::default()
    };
    config.tls.enabled = true;
    config.tls.intercepted_ports = vec![53, 853];
    let mut network = SmoltcpNetwork::build(
        config.resolve(&EnvNetworkSecretResolver).unwrap(),
        7,
        microsandbox_types::DeploymentProfile::MultiTenant,
        &crate::config::MultiTenantConfig::default(),
        HostRoutes {
            ipv4: true,
            ipv6: false,
            host_ipv4: Vec::new(),
            host_ipv4_networks: Vec::new(),
            host_ipv6: Vec::new(),
            host_ipv6_networks: Vec::new(),
        },
    )
    .unwrap();
    let policy = network.network_policy_handle();
    let mut guest = Guest::attach(&mut network);
    network.start(tokio::runtime::Handle::current()).unwrap();
    let connection = guest
        .open_to_host(53)
        .await
        .expect("DNS connection refused");
    assert_eq!(
        guest.dns_query(connection, "already-blocked.test").await,
        ResponseCode::NXDomain
    );
    policy.replace(NetworkPolicy::none());
    assert_eq!(
        guest.dns_query(connection, "newly-blocked.test").await,
        ResponseCode::NXDomain
    );
    assert_eq!(guest.state(connection), tcp::State::Established);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn changing_the_tcp_cap_preserves_established_connections() {
    use microsandbox_types::modify::NetworkModification;
    let port = host_service().await;
    let mut network = running_network(NetworkPolicy::allow_all());
    let settings = network.settings_handle();
    let mut guest = Guest::attach(&mut network);
    network.start(tokio::runtime::Handle::current()).unwrap();
    let first = guest.open_to_host(port).await.unwrap();
    guest.wait_for_banner(first).await;
    let cap = |n| NetworkModification {
        max_tcp_connections: Some(Some(n)),
        ..Default::default()
    };
    settings.prepare(&cap(1), None).await.unwrap().publish();
    assert!(guest.open_to_host(port).await.is_none());
    assert_eq!(guest.state(first), tcp::State::Established);
    settings.prepare(&cap(2), None).await.unwrap().publish();
    let second = guest.open_to_host(port).await.unwrap();
    guest.wait_for_banner(second).await;
    assert_eq!(guest.state(first), tcp::State::Established);
}
