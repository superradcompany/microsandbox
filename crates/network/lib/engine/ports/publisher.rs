//! Published port handling: host-side listeners that forward connections
//! into the guest VM via smoltcp.
//!
//! For each configured [`PublishedPort`], a tokio TCP listener or UDP socket
//! binds on the host. TCP connections are queued for the poll loop to create
//! smoltcp sockets into the guest. UDP datagrams are injected as guest-visible
//! packets, and guest replies to active peers are sent back through the same
//! host socket.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use parking_lot::Mutex;
use smoltcp::iface::{Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp;
use smoltcp::wire::{EthernetAddress, IpEndpoint};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::sync::{Notify, mpsc, oneshot};

use super::listeners::{ListenerContext, PortPublisherHandle};

use crate::config::{ConnectionLimit, PortProtocol, PublishedPort, TcpAcceptQueueSize};
use crate::netstack::shared::SharedState;
use crate::policy::{NetworkPolicy, NetworkPolicyHandle, Protocol};
use crate::tcp::deferred_close::DeferredClose;
use crate::tcp::socket::new_guest_socket;
use crate::udp::relay::{construct_udp_response, extract_udp_payload};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Bound finished TCP shutdown state independently of the active connection cap.
const MAX_RETAINED_INBOUND_TCP_CONNECTIONS: usize = 256;

/// TCP socket buffer sizes for inbound connections.
const TCP_RX_BUF_SIZE: usize = 65536;
const TCP_TX_BUF_SIZE: usize = 65536;

/// Release host response writers that stop making progress.
const HOST_WRITE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Preserve the small handoff channel when there is no active connection cap.
const INBOUND_HANDOFF_CAPACITY: usize = 64;

/// Shared waiting budget across all published TCP ports, including the held head.
const MAX_PENDING_INBOUND_CONNECTIONS: usize = 1024;

/// Bound how long a client waits for an active inbound connection slot.
const INBOUND_QUEUE_TIMEOUT: Duration = Duration::from_secs(30);

/// Channel capacity for relay tasks.
pub(super) const CHANNEL_CAPACITY: usize = 32;

/// Buffer size for reading from host sockets.
const RELAY_BUF_SIZE: usize = 16384;

/// Buffer size for host-side UDP published-port sockets.
const UDP_RELAY_BUF_SIZE: usize = 65535;

/// Idle timeout for UDP peers that have contacted a published port.
const UDP_PEER_TIMEOUT: Duration = Duration::from_secs(60);

/// First ephemeral source port used to represent host UDP peers inside the guest.
const UDP_EPHEMERAL_PORT_START: u16 = 49152;

/// Number of usable ephemeral ports from [`UDP_EPHEMERAL_PORT_START`] through `u16::MAX`.
const UDP_EPHEMERAL_PORT_COUNT: usize =
    (u16::MAX as usize) - (UDP_EPHEMERAL_PORT_START as usize) + 1;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Host sockets claimed for published ports.
///
/// Claiming them before the VM boots lets a taken port fail startup, rather than leaving a
/// running sandbox whose port never opens.
#[derive(Debug, Default)]
pub struct BoundPublishedPorts {
    pub(super) ports: Vec<BoundPublishedPort>,
    pub(crate) tcp_accept_queue_size: TcpAcceptQueueSize,
    pub(super) gateway_ipv4: Option<Ipv4Addr>,
    pub(super) gateway_ipv6: Option<Ipv6Addr>,
}

/// One published port and its host socket.
#[derive(Debug)]
pub(super) struct BoundPublishedPort {
    pub(super) port: PublishedPort,
    pub(super) bind_addr: SocketAddr,
    pub(super) socket: BoundPortSocket,
}

/// Host socket for one published port.
#[derive(Debug)]
pub(super) enum BoundPortSocket {
    Tcp(TcpListener),
    Udp {
        socket: UdpSocket,
        guest_ip: IpAddr,
        gateway_ip: IpAddr,
    },
}

/// A published host port could not be claimed.
#[derive(Debug, thiserror::Error)]
#[error("failed to publish {protocol} port {bind_addr}: {source}")]
pub struct PublishedPortBindError {
    /// Host address and port that could not be claimed.
    pub bind_addr: SocketAddr,
    /// Protocol of the published port.
    pub protocol: &'static str,
    /// Underlying socket error.
    #[source]
    pub source: std::io::Error,
}

/// Manages published port listeners and inbound connections.
///
/// Spawns tokio listeners for each published port. When connections arrive,
/// they are queued for the poll loop to create smoltcp sockets and initiate
/// connections to the guest.
pub struct PortPublisher {
    /// Receives accepted connections from listener tasks.
    inbound_rx: InboundReceiver,
    /// FIFO head retained while all active connection slots are occupied.
    pending_inbound: Option<InboundConnection>,
    /// Held to keep the channel open (listener tasks hold clones).
    _inbound_tx: InboundSender,
    /// Tracked inbound connections (smoltcp socket → relay state).
    connections: Vec<InboundRelay>,
    /// Guest IP that inbound connections are dialed to. Prefers IPv4 (the
    /// common case — most services bind `0.0.0.0` or dual-stack `::`, both
    /// of which accept v4) and falls back to IPv6 for v6-only sandboxes.
    /// `None` when neither family is active; listeners are not spawned.
    guest_ip: Option<IpAddr>,
    /// Guest IPv4, when active.
    guest_ipv4: Option<Ipv4Addr>,
    /// Guest IPv6, when active.
    guest_ipv6: Option<Ipv6Addr>,
    /// Ephemeral port counter.
    ephemeral_port: Arc<AtomicU16>,
    /// Maximum inbound connections (prevents resource exhaustion from host-side floods).
    max_inbound: Option<NonZeroUsize>,
    /// Finished flows, oldest first, kept outside the active admission budget.
    time_wait: VecDeque<SocketHandle>,
    /// Source ports reserved by active and retained TCP sockets.
    tcp_ports: HashSet<u16>,
    /// Last capacity warning, to keep host-side floods from flooding logs.
    last_capacity_warning: Option<Instant>,
    /// UDP published-port routes, keyed by guest-side port.
    udp_routes: Arc<Mutex<HashMap<u16, Vec<PublishedUdpRoute>>>>,
    /// Held to keep listener tasks alive.
    _listeners: PortPublisherHandle,
    network_policy: NetworkPolicyHandle,
}

/// An accepted host-side connection waiting to be wired to the guest.
pub(super) struct InboundConnection {
    /// The accepted host-side TCP stream.
    stream: TcpStream,
    /// Guest port to connect to.
    guest_port: u16,
    /// Capped admission deadline; unlimited handoffs have no waiting deadline.
    deadline: Option<Instant>,
    /// Held through active relay cleanup, so admission cannot exceed the combined budget.
    permit: Option<InboundPermit>,
}

/// Shared, dynamically resizable budget for queued and active inbound TCP connections.
struct InboundBudget {
    state: Mutex<InboundBudgetState>,
    /// Wakes unlimited listeners waiting for handoff queue space, or when the limit changes.
    handoff_space: Notify,
}

struct InboundBudgetState {
    /// Current active-connection limit (`None` = unlimited).
    limit: Option<NonZeroUsize>,
    /// Active relays plus connections currently queued or held as `pending_inbound`.
    in_use: usize,
    /// Connections currently waiting in the handoff channel.
    queued: usize,
    /// Unlimited backpressure depth before listeners pause accepting.
    handoff_capacity: usize,
    /// Extra waiting connections allowed above `limit` in limited mode.
    pending_allowance: usize,
}

/// Held by an accepted connection from enqueue through active relay retirement.
struct InboundPermit {
    budget: Arc<InboundBudget>,
}

/// Listener handoff and a shared budget for accepted active and waiting clients.
#[derive(Clone)]
pub(super) struct InboundSender {
    tx: mpsc::UnboundedSender<InboundConnection>,
    budget: Arc<InboundBudget>,
}

/// Poll-loop receiver paired with [`InboundSender`].
pub(super) struct InboundReceiver {
    rx: mpsc::UnboundedReceiver<InboundConnection>,
    budget: Arc<InboundBudget>,
}

impl Drop for InboundPermit {
    fn drop(&mut self) {
        let mut state = self.budget.state.lock();
        state.in_use = state.in_use.saturating_sub(1);
    }
}

impl InboundSender {
    /// Resize the shared admission budget live without touching active relays.
    fn set_limit(&self, limit: Option<NonZeroUsize>) {
        self.budget.state.lock().limit = limit;
        self.budget.handoff_space.notify_waiters();
    }

    #[cfg(test)]
    fn try_send_for_test(&self, mut conn: InboundConnection) {
        let mut state = self.budget.state.lock();
        if conn.permit.is_none() {
            state.in_use += 1;
            conn.permit = Some(InboundPermit {
                budget: Arc::clone(&self.budget),
            });
        }
        state.queued += 1;
        drop(state);
        self.tx.send(conn).unwrap();
    }
}

impl InboundReceiver {
    pub(super) fn try_recv(&mut self) -> Result<InboundConnection, mpsc::error::TryRecvError> {
        let conn = self.rx.try_recv()?;
        let mut state = self.budget.state.lock();
        state.queued = state.queued.saturating_sub(1);
        drop(state);
        self.budget.handoff_space.notify_one();
        Ok(conn)
    }

    #[cfg(test)]
    async fn recv(&mut self) -> Option<InboundConnection> {
        let conn = self.rx.recv().await?;
        let mut state = self.budget.state.lock();
        state.queued = state.queued.saturating_sub(1);
        drop(state);
        self.budget.handoff_space.notify_one();
        Some(conn)
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.rx.is_empty()
    }
}

pub(super) fn inbound_channel(
    limit: Option<NonZeroUsize>,
    handoff_capacity: usize,
    pending_allowance: usize,
) -> (InboundSender, InboundReceiver) {
    let (tx, rx) = mpsc::unbounded_channel();
    let budget = Arc::new(InboundBudget {
        state: Mutex::new(InboundBudgetState {
            limit,
            in_use: 0,
            queued: 0,
            handoff_capacity,
            pending_allowance,
        }),
        handoff_space: Notify::new(),
    });
    (
        InboundSender {
            tx,
            budget: Arc::clone(&budget),
        },
        InboundReceiver { rx, budget },
    )
}

#[cfg(test)]
pub(super) fn inbound_channel_for_test() -> (InboundSender, InboundReceiver) {
    inbound_channel(
        None,
        INBOUND_HANDOFF_CAPACITY,
        MAX_PENDING_INBOUND_CONNECTIONS,
    )
}

/// A host UDP socket that can send replies for active peers.
pub(super) struct PublishedUdpRoute {
    /// Host bind address for diagnostics.
    pub(super) bind_addr: SocketAddr,
    /// Send guest reply payloads to the UDP listener task.
    pub(super) outbound_tx: mpsc::Sender<PublishedUdpOutbound>,
    /// NAT mappings for peers that recently sent datagrams to this published port.
    pub(super) peers: Arc<Mutex<PublishedUdpPeers>>,
}

/// Guest response payload for a host peer.
pub(super) struct PublishedUdpOutbound {
    peer: SocketAddr,
    payload: Bytes,
}

/// Active UDP peer NAT mappings for one published route.
#[derive(Default)]
pub(super) struct PublishedUdpPeers {
    host_to_guest: HashMap<SocketAddr, PublishedUdpPeer>,
    guest_to_host: HashMap<SocketAddr, SocketAddr>,
}

/// One host peer as represented on the guest-side virtual network.
struct PublishedUdpPeer {
    names: Arc<[String]>,
    guest_addr: SocketAddr,
    last_seen: Instant,
}

/// A single inbound connection relay (host socket ↔ smoltcp socket).
struct InboundRelay {
    handle: SocketHandle,
    /// Releases accepted capacity when the relay leaves the active set.
    _permit: Option<InboundPermit>,
    peer: SocketAddr,
    guest_port: u16,
    /// Policy that admitted this relay or last revalidated it.
    checked_policy: Arc<NetworkPolicy>,
    names: Arc<[String]>,
    task: Option<tokio::task::AbortHandle>,
    /// Set only after the host relay has finished draining or its client has gone away.
    host_finished: Arc<AtomicBool>,
    /// Sends guest data to the host. Dropped after guest FIN and buffered data drain.
    to_host: Option<mpsc::Sender<Bytes>>,
    /// Data removed from smoltcp while the host relay channel was full.
    read_buf: Option<Bytes>,
    /// Receives host data. Sender closure signals host EOF or relay task exit.
    from_host: mpsc::Receiver<Bytes>,
    /// Partial data that couldn't be fully written to smoltcp socket.
    write_buf: Option<(Bytes, usize)>,
    /// Progress deadline while draining after the host task exits.
    deferred_close: DeferredClose,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum BindExposure {
    /// Listener is reachable only through host loopback.
    Loopback,
    /// Listener is reachable through every host interface in that address family.
    Wildcard,
    /// Listener is reachable through one non-loopback host interface address.
    Interface,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl BoundPublishedPorts {
    /// Claim the host socket for each published port.
    ///
    /// Ports that cannot reach the guest are skipped with a warning. Any other failure is
    /// returned, and every socket claimed so far is released.
    pub fn bind(
        ports: &[PublishedPort],
        tcp_accept_queue_size: TcpAcceptQueueSize,
        guest_ipv4: Option<Ipv4Addr>,
        guest_ipv6: Option<Ipv6Addr>,
        gateway_ipv4: Option<Ipv4Addr>,
        gateway_ipv6: Option<Ipv6Addr>,
        tokio_handle: &tokio::runtime::Handle,
    ) -> Result<Self, PublishedPortBindError> {
        if guest_ipv4.is_none() && guest_ipv6.is_none() {
            if !ports.is_empty() {
                tracing::warn!(
                    count = ports.len(),
                    "skipping published port listeners: guest has no IPv4 or IPv6 address",
                );
            }
            return Ok(Self::default());
        }

        // Tokio sockets register with the runtime that is current when they are created.
        let _runtime = tokio_handle.enter();
        let mut bound = Vec::with_capacity(ports.len());

        for port in ports {
            let bind_addr = SocketAddr::new(port.host_bind, port.host_port);
            let socket = match port.protocol {
                PortProtocol::Tcp => {
                    let listener =
                        bind_listener(bind_addr, tcp_accept_queue_size).map_err(|source| {
                            PublishedPortBindError {
                                bind_addr,
                                protocol: "TCP",
                                source,
                            }
                        })?;
                    BoundPortSocket::Tcp(listener)
                }
                PortProtocol::Udp => {
                    let Some((guest_ip, gateway_ip)) = udp_ips_for_bind(
                        port.host_bind,
                        guest_ipv4,
                        guest_ipv6,
                        gateway_ipv4,
                        gateway_ipv6,
                    ) else {
                        tracing::warn!(
                            bind = %bind_addr,
                            guest_port = port.guest_port,
                            "skipping UDP published port: guest has no matching gateway/guest IP family",
                        );
                        continue;
                    };

                    let socket =
                        bind_udp_socket(bind_addr).map_err(|source| PublishedPortBindError {
                            bind_addr,
                            protocol: "UDP",
                            source,
                        })?;
                    BoundPortSocket::Udp {
                        socket,
                        guest_ip,
                        gateway_ip,
                    }
                }
            };

            bound.push(BoundPublishedPort {
                port: port.clone(),
                bind_addr,
                socket,
            });
        }

        Ok(Self {
            ports: bound,
            tcp_accept_queue_size,
            gateway_ipv4,
            gateway_ipv6,
        })
    }

    /// Reopen the reserved sockets to discard their queues before forwarding.
    ///
    /// Returns the failed endpoint and releases the entire set if any bind fails.
    pub(crate) fn replace(
        &mut self,
        tokio_handle: &tokio::runtime::Handle,
    ) -> Result<(), PublishedPortBindError> {
        let _runtime = tokio_handle.enter();
        self.ports = std::mem::take(&mut self.ports)
            .into_iter()
            .map(|port| port.reopen(self.tcp_accept_queue_size))
            .collect::<Result<_, _>>()?;
        Ok(())
    }
}

impl BoundPublishedPort {
    fn reopen(mut self, backlog: TcpAcceptQueueSize) -> Result<Self, PublishedPortBindError> {
        let protocol = match &self.socket {
            BoundPortSocket::Tcp(_) => "TCP",
            BoundPortSocket::Udp { .. } => "UDP",
        };
        let address = match &self.socket {
            BoundPortSocket::Tcp(listener) => listener.local_addr(),
            BoundPortSocket::Udp { socket, .. } => socket.local_addr(),
        }
        .map_err(|source| PublishedPortBindError {
            bind_addr: self.bind_addr,
            protocol,
            source,
        })?;

        // Use the actual address so a port originally set to zero keeps its assigned number.
        let socket = match self.socket {
            BoundPortSocket::Tcp(listener) => {
                drop(listener);
                bind_listener(address, backlog).map(BoundPortSocket::Tcp)
            }
            BoundPortSocket::Udp {
                socket,
                guest_ip,
                gateway_ip,
            } => {
                drop(socket);
                bind_udp_socket(address).map(|socket| BoundPortSocket::Udp {
                    socket,
                    guest_ip,
                    gateway_ip,
                })
            }
        }
        .map_err(|source| PublishedPortBindError {
            bind_addr: address,
            protocol,
            source,
        })?;

        self.bind_addr = address;
        self.socket = socket;
        Ok(self)
    }
}

impl PortPublisher {
    /// Create a new publisher and spawn listeners for all published ports.
    ///
    /// Listeners are only spawned when at least one of `guest_ipv4` /
    /// `guest_ipv6` is `Some`; published ports need a smoltcp dial target.
    /// Create a new port publisher for the given bound host listeners.
    ///
    /// Preserves the original public constructor signature; callers that wire
    /// live listener and policy replacement use [`Self::with_live_controls`].
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        published_ports: BoundPublishedPorts,
        max_inbound_tcp_connections: Option<ConnectionLimit>,
        guest_ipv4: Option<Ipv4Addr>,
        guest_ipv6: Option<Ipv6Addr>,
        gateway_mac: [u8; 6],
        guest_mac: [u8; 6],
        policy: Arc<NetworkPolicy>,
        shared: Arc<SharedState>,
        tokio_handle: &tokio::runtime::Handle,
    ) -> Self {
        Self::with_live_controls(
            published_ports,
            PortPublisherHandle::default(),
            max_inbound_tcp_connections,
            guest_ipv4,
            guest_ipv6,
            gateway_mac,
            guest_mac,
            NetworkPolicyHandle::new((*policy).clone()),
            shared,
            tokio_handle,
        )
    }

    /// Create a port publisher wired to live listener and policy controls.
    ///
    /// Each TCP listener task gates accepted connections through
    /// `evaluate_ingress` on the policy snapshot current at accept time
    /// before queuing them; rejected connections drop with TCP RST
    /// (zero-linger) so the peer observes `ECONNRESET`. UDP listeners
    /// evaluate the snapshot current for each inbound datagram.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn with_live_controls(
        published_ports: BoundPublishedPorts,
        listeners: PortPublisherHandle,
        max_inbound_tcp_connections: Option<ConnectionLimit>,
        guest_ipv4: Option<Ipv4Addr>,
        guest_ipv6: Option<Ipv6Addr>,
        gateway_mac: [u8; 6],
        guest_mac: [u8; 6],
        network_policy: NetworkPolicyHandle,
        shared: Arc<SharedState>,
        tokio_handle: &tokio::runtime::Handle,
    ) -> Self {
        let inbound_limit = max_inbound_tcp_connections.unwrap_or(ConnectionLimit::Unlimited);
        // Include still-unused active slots: a cold burst must not exhaust the
        // waiting allowance before the poll loop has admitted its first clients.
        // The shared budget resizes dynamically when `set_limit` changes the cap live.
        let (inbound_tx, inbound_rx) = inbound_channel(
            inbound_limit.cap(),
            INBOUND_HANDOFF_CAPACITY,
            MAX_PENDING_INBOUND_CONNECTIONS,
        );
        let udp_routes = Arc::new(Mutex::new(HashMap::new()));
        let ephemeral_port = Arc::new(AtomicU16::new(49152));

        let guest_ip = guest_ipv4
            .map(IpAddr::V4)
            .or_else(|| guest_ipv6.map(IpAddr::V6));

        let backlog = published_ports.tcp_accept_queue_size;
        let gateway_ipv4 = published_ports
            .gateway_ipv4
            .or_else(|| shared.gateway_ipv4());
        let gateway_ipv6 = published_ports
            .gateway_ipv6
            .or_else(|| shared.gateway_ipv6());
        listeners.initialize_bound(
            published_ports,
            ListenerContext {
                backlog,
                inbound_limit: Arc::new(Mutex::new(inbound_limit)),
                inbound: inbound_tx.clone(),
                routes: udp_routes.clone(),
                guest_ipv4,
                guest_ipv6,
                gateway_ipv4,
                gateway_ipv6,
                ephemeral: ephemeral_port.clone(),
                gateway_mac,
                guest_mac,
                policy: network_policy.clone(),
                shared,
                runtime: tokio_handle.clone(),
            },
        );

        Self {
            _listeners: listeners,
            network_policy,
            inbound_rx,
            pending_inbound: None,
            _inbound_tx: inbound_tx,
            connections: Vec::new(),
            guest_ip,
            guest_ipv4,
            guest_ipv6,
            ephemeral_port,
            max_inbound: inbound_limit.cap(),
            time_wait: VecDeque::new(),
            tcp_ports: HashSet::new(),
            last_capacity_warning: None,
            udp_routes,
        }
    }

    /// Update the admission cap and shared waiting budget without evicting established relays.
    pub(crate) fn set_limit(&mut self, limit: Option<NonZeroUsize>) {
        self.max_inbound = limit;
        self._inbound_tx.set_limit(limit);
        self._listeners
            .set_inbound_limit(limit.map_or(ConnectionLimit::Unlimited, ConnectionLimit::Limited));
    }

    /// Accept queued inbound connections: create smoltcp sockets and
    /// initiate connections to the guest.
    ///
    /// Must be called each poll iteration.
    pub fn accept_inbound(
        &mut self,
        iface: &mut Interface,
        sockets: &mut SocketSet<'_>,
        shared: &Arc<SharedState>,
        tokio_handle: &tokio::runtime::Handle,
    ) {
        // No guest IP means listeners weren't spawned; the channel is empty
        // and there's nothing to do.
        let Some(guest_ip) = self.guest_ip else {
            return;
        };

        self.retire_finished(sockets);

        // Reclaim completed sockets before applying the admission limit rather
        // than waiting for the poll loop's periodic cleanup.
        if self
            .max_inbound
            .is_some_and(|limit| self.connections.len() >= limit.get())
        {
            self.cleanup_closed(sockets);
        }

        loop {
            let Some(conn) = self
                .pending_inbound
                .take()
                .or_else(|| self.inbound_rx.try_recv().ok())
            else {
                break;
            };

            if !matches!(conn.stream.take_error(), Ok(None)) {
                continue;
            }
            if conn
                .deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
            {
                shared.record_inbound_tcp_rejection();
                self.warn_capacity("inbound queue wait expired");
                reject_with_rst(&conn.stream);
                continue;
            }
            let Ok(peer) = conn.stream.peer_addr() else {
                continue;
            };
            let policy = self.network_policy.load();
            if policy
                .evaluate_ingress(peer, conn.guest_port, Protocol::Tcp, shared)
                .is_deny()
            {
                reject_with_rst(&conn.stream);
                continue;
            }

            if self
                .max_inbound
                .is_some_and(|limit| self.connections.len() >= limit.get())
            {
                self.pending_inbound = Some(conn);
                break;
            }

            let mut socket = new_guest_socket(TCP_RX_BUF_SIZE, TCP_TX_BUF_SIZE, shared.tcp_nagle);

            // Connect to the guest.
            let remote = IpEndpoint::new(guest_ip.into(), conn.guest_port);
            let local_port = self.alloc_ephemeral_port().or_else(|| {
                self.cleanup_closed(sockets);
                self.alloc_ephemeral_port()
            });
            let Some(local_port) = local_port else {
                self.warn_capacity("TCP source ports exhausted");
                reject_with_rst(&conn.stream);
                continue;
            };

            if socket.connect(iface.context(), remote, local_port).is_err() {
                tracing::debug!(
                    guest_port = conn.guest_port,
                    "failed to connect smoltcp socket to guest",
                );
                reject_with_rst(&conn.stream);
                continue;
            }

            let handle = sockets.add(socket);
            self.tcp_ports.insert(local_port);

            // Create channel pair for relay.
            let (to_host_tx, to_host_rx) = mpsc::channel(CHANNEL_CAPACITY);
            let (from_host_tx, from_host_rx) = mpsc::channel(CHANNEL_CAPACITY);

            // Spawn relay task: host TcpStream ↔ channels.
            let shared_clone = shared.clone();
            let host_finished = Arc::new(AtomicBool::new(false));
            let finished = host_finished.clone();
            let task = tokio_handle.spawn(async move {
                let _ =
                    inbound_relay_task(conn.stream, to_host_rx, from_host_tx, shared_clone.clone())
                        .await;
                finished.store(true, Ordering::Release);
                shared_clone.proxy_wake.wake();
            });

            self.connections.push(InboundRelay {
                handle,
                _permit: conn.permit,
                peer,
                guest_port: conn.guest_port,
                checked_policy: policy,
                names: shared.flow_hostnames(peer.ip()),
                task: Some(task.abort_handle()),
                host_finished,
                to_host: Some(to_host_tx),
                read_buf: None,
                from_host: from_host_rx,
                write_buf: None,
                deferred_close: DeferredClose::default(),
            });
        }
    }

    /// Revoke denied peers without changing listeners or allowed relays.
    pub fn revoke_denied(
        &mut self,
        sockets: &mut SocketSet<'_>,
        policy: &Arc<NetworkPolicy>,
        shared: &SharedState,
    ) {
        // DNS expiry must not invalidate an established admission. Revisit peers
        // when the policy changes, just as the outbound connection tracker does.
        for connection in &mut self.connections {
            if Arc::ptr_eq(&connection.checked_policy, policy) {
                continue;
            }
            connection.checked_policy = Arc::clone(policy);
            if !policy
                .evaluate_ingress_flow(
                    connection.peer,
                    connection.guest_port,
                    Protocol::Tcp,
                    shared,
                    &connection.names,
                )
                .is_deny()
            {
                continue;
            }
            sockets.get_mut::<tcp::Socket>(connection.handle).abort();
            if let Some(task) = connection.task.take() {
                task.abort();
            }
            connection.to_host = None;
            connection.from_host.close();
            connection.read_buf = None;
            connection.write_buf = None;
            connection.host_finished.store(true, Ordering::Release);
        }
    }

    /// Remove published UDP return paths for peers denied by a policy update.
    pub(crate) fn revoke_udp_denied(&self, policy: &NetworkPolicy, shared: &SharedState) {
        for (guest_port, routes) in self.udp_routes.lock().iter() {
            for route in routes {
                let mut peers = route.peers.lock();
                peers.host_to_guest.retain(|peer, mapping| {
                    !policy
                        .evaluate_ingress_flow(
                            *peer,
                            *guest_port,
                            Protocol::Udp,
                            shared,
                            &mapping.names,
                        )
                        .is_deny()
                });
                let PublishedUdpPeers {
                    host_to_guest,
                    guest_to_host,
                } = &mut *peers;
                guest_to_host.retain(|_, peer| host_to_guest.contains_key(peer));
            }
        }
    }

    /// Surface capacity failures without emitting one warning per rejected connection.
    fn warn_capacity(&mut self, reason: &str) {
        let now = Instant::now();
        if self
            .last_capacity_warning
            .is_none_or(|last| now.duration_since(last) >= Duration::from_secs(1))
        {
            tracing::warn!(reason, limit = ?self.max_inbound, active = self.connections.len(),
                "published port: capacity exhausted; rejecting connection");
            self.last_capacity_warning = Some(now);
        }
    }

    /// Earliest queued-admission or response-drain deadline for the poll loop.
    pub(crate) fn next_deadline_delay(&self) -> Option<Duration> {
        self.connections
            .iter()
            .filter_map(|relay| relay.deferred_close.poll_delay())
            .chain(
                self.pending_inbound
                    .as_ref()
                    .and_then(|conn| conn.deadline)
                    .map(|deadline| deadline.saturating_duration_since(Instant::now())),
            )
            .min()
    }

    /// Relay data between smoltcp sockets and host relay tasks.
    pub fn relay_data(&mut self, sockets: &mut SocketSet<'_>) {
        let mut relay_buf = [0u8; RELAY_BUF_SIZE];

        for relay in &mut self.connections {
            let socket = sockets.get_mut::<tcp::Socket>(relay.handle);

            if matches!(socket.state(), tcp::State::Closed) {
                // Wake an idle relay after reset. A host that already sent EOF
                // can still finish writing the response queued in its channel.
                relay.to_host = None;
                relay.from_host.close();
                relay.deferred_close = DeferredClose::default();
                continue;
            }

            // Detect relay task exit — close the smoltcp socket.
            let relay_exited = match &relay.to_host {
                Some(to_host) => to_host.is_closed(),
                // After guest FIN, use the remaining channel to detect host EOF or task exit.
                None => relay.from_host.is_closed(),
            };
            if relay_exited {
                let queued_before = socket.send_queue();
                write_host_data(socket, relay);
                let written = socket.send_queue() - queued_before;
                relay
                    .deferred_close
                    .finish(socket, relay.write_buf.is_some(), written);

                continue;
            }

            // smoltcp → host: flush read_buf first, then read from socket.
            if let Some(to_host) = &relay.to_host {
                if let Some(pending) = relay.read_buf.take()
                    && let Err(unsent) = try_send_to_host_relay(to_host, pending)
                {
                    relay.read_buf = Some(unsent);
                }

                if relay.read_buf.is_none() {
                    while socket.can_recv() {
                        match socket.recv_slice(&mut relay_buf) {
                            Ok(n) if n > 0 => {
                                let data = Bytes::copy_from_slice(&relay_buf[..n]);
                                if let Err(unsent) = try_send_to_host_relay(to_host, data) {
                                    relay.read_buf = Some(unsent);
                                    break;
                                }
                            }
                            _ => break,
                        }
                    }
                }

                // CLOSE-WAIT covers guest-first FIN; the other states cover FIN
                // after the host half-closes. Forward EOF only after draining guest data.
                if matches!(
                    socket.state(),
                    tcp::State::CloseWait
                        | tcp::State::LastAck
                        | tcp::State::Closing
                        | tcp::State::TimeWait
                ) && relay.read_buf.is_none()
                    && !socket.can_recv()
                {
                    relay.to_host = None;
                }
            }

            // host → smoltcp: write pending data, then drain channel.
            write_host_data(socket, relay);

            // Forward host EOF after draining its data and completing the handshake.
            // Closing in SYN-SENT would drop the connection instead of sending FIN.
            if relay.from_host.is_closed()
                && relay.from_host.is_empty()
                && relay.write_buf.is_none()
                && socket.may_send()
            {
                socket.close();
            }
        }
    }

    /// Relay a guest UDP datagram to a host peer that recently sent traffic
    /// to a UDP published port.
    ///
    /// Returns `true` when the frame belongs to a published-port flow and
    /// should be consumed by the caller.
    pub fn relay_udp_outbound(&self, frame: &[u8], src: SocketAddr, dst: SocketAddr) -> bool {
        if !self.is_guest_ip(src.ip()) {
            return false;
        }

        let Some(payload) = extract_udp_payload(frame) else {
            return false;
        };

        let routes = self.udp_routes.lock();
        let Some(routes) = routes.get(&src.port()) else {
            return false;
        };

        let now = Instant::now();
        for route in routes {
            let mut peers = route.peers.lock();
            cleanup_udp_peer_mappings(&mut peers, now);
            let Some(peer) = peers.guest_to_host.get(&dst).copied() else {
                continue;
            };
            drop(peers);

            let outbound = PublishedUdpOutbound {
                peer,
                payload: Bytes::copy_from_slice(payload),
            };
            if route.outbound_tx.try_send(outbound).is_err() {
                tracing::debug!(
                    bind = %route.bind_addr,
                    peer = %peer,
                    "published UDP reply dropped because outbound queue is unavailable",
                );
            }
            return true;
        }

        false
    }

    /// Retain shutdown state without charging it against the active connection cap.
    fn retire_finished(&mut self, sockets: &mut SocketSet<'_>) {
        let retained = &mut self.time_wait;
        self.connections.retain(|relay| {
            let socket = sockets.get::<tcp::Socket>(relay.handle);
            let finished = socket.state() == tcp::State::TimeWait
                && relay.host_finished.load(Ordering::Acquire);
            if finished {
                retained.push_back(relay.handle);
            }
            !finished
        });

        while self.time_wait.len() > MAX_RETAINED_INBOUND_TCP_CONNECTIONS {
            let handle = self.time_wait.pop_front().unwrap();
            let socket = sockets.get::<tcp::Socket>(handle);
            if let Some(endpoint) = socket.local_endpoint() {
                self.tcp_ports.remove(&endpoint.port);
            }
            sockets.remove(handle);
        }
    }

    /// Remove closed inbound connections.
    ///
    /// Only removes sockets in `Closed` state after any pending reset is sent.
    /// Sockets in `TimeWait` are left for smoltcp's 2*MSL timer to handle naturally.
    pub fn cleanup_closed(&mut self, sockets: &mut SocketSet<'_>) {
        self.connections.retain(|relay| {
            let socket = sockets.get::<tcp::Socket>(relay.handle);
            let closed = matches!(socket.state(), tcp::State::Closed)
                && socket.remote_endpoint().is_none()
                && relay.host_finished.load(Ordering::Acquire);
            if closed {
                sockets.remove(relay.handle);
            }
            !closed
        });

        self.time_wait.retain(|&handle| {
            let closed = sockets.get::<tcp::Socket>(handle).state() == tcp::State::Closed;
            if closed {
                sockets.remove(handle);
            }
            !closed
        });

        self.tcp_ports.clear();
        for handle in self
            .connections
            .iter()
            .map(|relay| relay.handle)
            .chain(self.time_wait.iter().copied())
        {
            if let Some(endpoint) = sockets.get::<tcp::Socket>(handle).local_endpoint() {
                self.tcp_ports.insert(endpoint.port);
            }
        }

        self.cleanup_udp_peers();
    }

    fn alloc_ephemeral_port(&self) -> Option<u16> {
        // Skip ports still owned by active or TIME-WAIT sockets after wrapping.
        for _ in 0..=u16::MAX {
            let port = self.ephemeral_port.fetch_add(1, Ordering::Relaxed);
            if port < UDP_EPHEMERAL_PORT_START {
                self.ephemeral_port
                    .store(UDP_EPHEMERAL_PORT_START, Ordering::Relaxed);
                continue;
            }
            if !self.tcp_ports.contains(&port) {
                return Some(port);
            }
        }

        None
    }

    fn cleanup_udp_peers(&self) {
        let now = Instant::now();
        for routes in self.udp_routes.lock().values() {
            for route in routes {
                cleanup_udp_peer_mappings(&mut route.peers.lock(), now);
            }
        }
    }

    fn is_guest_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => self.guest_ipv4 == Some(ip),
            IpAddr::V6(ip) => self.guest_ipv6 == Some(ip),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Set zero-linger on a stream so the kernel sends a TCP RST instead of
/// the default FIN close when the stream drops. Used for deliberate
/// rejection paths (policy deny, max-inbound exhaustion,
/// smoltcp-connect failure) so the peer sees `ECONNRESET` rather than
/// a graceful close that looks like the server simply went away.
///
/// Goes through `socket2` rather than tokio's deprecated
/// `TcpStream::set_linger` so the call site doesn't trip
/// `#[deny(deprecated)]` in clippy. The cast to `SockRef` is
/// zero-cost — it borrows the underlying fd.
fn reject_with_rst(stream: &TcpStream) {
    let _ = socket2::SockRef::from(stream).set_linger(Some(Duration::ZERO));
}

/// Bind a published port's listener with an explicit accept-queue depth.
///
/// `TcpListener::bind` leaves the backlog to mio, which passes 128. Connections that arrive while
/// the queue is full never reach the accept loop, so a burst larger than the queue -- for example
/// a reverse proxy fanning out one browser's page load of a modern web app -- can surface as
/// failed upstream connections and, behind the proxy, as 502s. That is one possible cause of such
/// failures, not the only one: the publisher's own cap on tracked inbound connections
/// (`max_inbound`) bounds active relays. A separate shared waiting queue defers
/// admission while that budget is full; overflow and expired waits reset the client.
///
/// Goes through `TcpSocket` only so the backlog can be stated; everything else matches
/// `TcpListener::bind`. That includes `SO_REUSEADDR` on Unix, so a listener can be re-created
/// without waiting out `TIME_WAIT`, and deliberately not on Windows, where the option would let
/// another socket bind over a port that is still in use.
pub(super) fn bind_listener(
    bind_addr: SocketAddr,
    backlog: TcpAcceptQueueSize,
) -> std::io::Result<TcpListener> {
    let socket = if bind_addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    #[cfg(not(windows))]
    socket.set_reuseaddr(true)?;
    socket.bind(bind_addr)?;
    socket.listen(backlog.get())
}

/// Bind a published UDP port. Must run inside the tokio runtime that will own the socket.
fn bind_udp_socket(bind_addr: SocketAddr) -> std::io::Result<UdpSocket> {
    let socket = std::net::UdpSocket::bind(bind_addr)?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket)
}

/// Listener task: accepts TCP connections on the host, runs each
/// through the network policy's ingress evaluator, and queues
/// allowed connections for the publisher's accept loop. Denied
/// connections are dropped with TCP RST (zero-linger) so the peer
/// sees `ECONNRESET` rather than a graceful close.
pub(super) async fn tcp_listener_task(
    listener: Arc<TcpListener>,
    guest_port: u16,
    inbound_limit: Arc<Mutex<ConnectionLimit>>,
    inbound_tx: InboundSender,
    network_policy: NetworkPolicyHandle,
    shared: Arc<SharedState>,
    mut stop: oneshot::Receiver<()>,
) -> std::io::Result<()> {
    let bind_addr = listener.local_addr()?;
    log_published_port_listener("TCP", bind_addr, guest_port);

    loop {
        let (stream, peer) = tokio::select! {
            biased;
            _ = &mut stop => break,
            _ = inbound_tx.tx.closed() => return Ok(()),
            accepted = listener.accept() => accepted?,
        };

        // Policy gate: peer source IP and the guest's listening port. The
        // snapshot is loaded per accept, so an ingress rule added while the
        // listener is idle applies to the next peer that connects.
        let action =
            network_policy
                .load()
                .evaluate_ingress(peer, guest_port, Protocol::Tcp, &shared);
        if action.is_deny() {
            tracing::debug!(
                peer = %peer,
                guest_port,
                "ingress denied by policy; sending RST",
            );
            reject_with_rst(&stream);
            drop(stream);
            continue;
        }

        let conn = InboundConnection {
            stream,
            guest_port,
            deadline: inbound_limit
                .lock()
                .cap()
                .map(|_| Instant::now() + INBOUND_QUEUE_TIMEOUT),
            permit: None,
        };
        if !queue_inbound_connection(&inbound_tx, conn, &shared).await {
            break; // Publisher dropped.
        }
    }

    Ok(())
}

/// UDP listener task: receives host datagrams, injects them into the guest,
/// and sends guest replies back to active peers through the same socket.
#[allow(clippy::too_many_arguments)]
pub(super) async fn udp_listener_task(
    socket: Arc<UdpSocket>,
    guest_ip: IpAddr,
    gateway_ip: IpAddr,
    guest_port: u16,
    mut outbound_rx: mpsc::Receiver<PublishedUdpOutbound>,
    peers: Arc<Mutex<PublishedUdpPeers>>,
    ephemeral_port: Arc<AtomicU16>,
    network_policy: NetworkPolicyHandle,
    shared: Arc<SharedState>,
    gateway_mac: EthernetAddress,
    guest_mac: EthernetAddress,
) -> std::io::Result<()> {
    let bind_addr = socket.local_addr()?;
    log_published_port_listener("UDP", bind_addr, guest_port);

    let mut buf = vec![0u8; UDP_RELAY_BUF_SIZE];
    loop {
        tokio::select! {
            inbound = socket.recv_from(&mut buf) => {
                let (n, peer) = inbound?;
                let guest_peer = {
                    let mut peers = peers.lock();
                    cleanup_udp_peer_mappings(&mut peers, Instant::now());
                    let names = peers.host_to_guest.get(&peer).map(|p| p.names.as_ref()).unwrap_or_default();
                    let action = network_policy.load().evaluate_ingress_flow(peer, guest_port, Protocol::Udp, &shared, names);
                    if action.is_deny() {
                        tracing::debug!(peer = %peer, guest_port, "UDP ingress denied by policy");
                        continue;
                    }
                    resolve_udp_guest_peer(peer, gateway_ip, &mut peers, &ephemeral_port, || shared.flow_hostnames(peer.ip()))
                };
                let Some(guest_peer) = guest_peer else { continue; };
                inject_udp_datagram_to_guest(
                    guest_peer,
                    SocketAddr::new(guest_ip, guest_port),
                    &buf[..n],
                    &shared,
                    gateway_mac,
                    guest_mac,
                );
            }
            outbound = outbound_rx.recv() => {
                let Some(outbound) = outbound else {
                    break;
                };
                // A reply may already be queued when the policy changes.
                let permitted = peers.lock().host_to_guest.get(&outbound.peer).is_some_and(|mapping| {
                    !network_policy.load().evaluate_ingress_flow(outbound.peer, guest_port, Protocol::Udp, &shared, &mapping.names).is_deny()
                });
                if !permitted {
                    continue;
                }
                if let Err(e) = socket.send_to(&outbound.payload, outbound.peer).await {
                    tracing::debug!(
                        peer = %outbound.peer,
                        error = %e,
                        "published UDP send to host peer failed",
                    );
                }
            }
        }
    }

    Ok(())
}

fn log_published_port_listener(protocol: &'static str, bind_addr: SocketAddr, guest_port: u16) {
    match bind_exposure(bind_addr.ip()) {
        BindExposure::Loopback => {
            tracing::debug!(
                protocol,
                bind = %bind_addr,
                guest_port,
                "published port listener started on host loopback",
            );
        }
        BindExposure::Wildcard => {
            tracing::warn!(
                protocol,
                bind = %bind_addr,
                guest_port,
                windows_firewall_prompt = cfg!(windows),
                "published port is listening on all host interfaces",
            );
        }
        BindExposure::Interface => {
            tracing::warn!(
                protocol,
                bind = %bind_addr,
                guest_port,
                windows_firewall_prompt = cfg!(windows),
                "published port is listening on a non-loopback host interface",
            );
        }
    }
}

fn bind_exposure(ip: IpAddr) -> BindExposure {
    if ip.is_loopback() {
        BindExposure::Loopback
    } else if ip.is_unspecified() {
        BindExposure::Wildcard
    } else {
        BindExposure::Interface
    }
}

/// Queue without spawning a task or allocating guest buffers for each waiting client.
async fn queue_inbound_connection(
    inbound_tx: &InboundSender,
    mut conn: InboundConnection,
    shared: &SharedState,
) -> bool {
    loop {
        let notified = inbound_tx.budget.handoff_space.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let wait_for_space = {
            if inbound_tx.tx.is_closed() {
                return false;
            }
            let mut state = inbound_tx.budget.state.lock();
            if let Some(limit) = state.limit {
                let budget_cap = limit.get().saturating_add(state.pending_allowance);
                if state.in_use >= budget_cap {
                    drop(state);
                    shared.record_inbound_tcp_rejection();
                    reject_with_rst(&conn.stream);
                    return true;
                }
                if conn.deadline.is_none() {
                    conn.deadline = Some(Instant::now() + INBOUND_QUEUE_TIMEOUT);
                }
                if conn.permit.is_none() {
                    state.in_use += 1;
                    conn.permit = Some(InboundPermit {
                        budget: Arc::clone(&inbound_tx.budget),
                    });
                }
                state.queued += 1;
                false
            } else if state.queued < state.handoff_capacity {
                conn.deadline = None;
                if conn.permit.is_none() {
                    state.in_use += 1;
                    conn.permit = Some(InboundPermit {
                        budget: Arc::clone(&inbound_tx.budget),
                    });
                }
                state.queued += 1;
                false
            } else {
                true
            }
        };

        if wait_for_space {
            // Unlimited admission preserves listener backpressure: the kernel backlog
            // absorbs bursts while the poll loop catches up with this bounded handoff.
            tokio::select! {
                _ = &mut notified => continue,
                _ = inbound_tx.tx.closed() => return false,
            }
        }

        if inbound_tx.tx.send(conn).is_err() {
            let mut state = inbound_tx.budget.state.lock();
            state.queued = state.queued.saturating_sub(1);
            return false;
        }
        shared.proxy_wake.wake();
        return true;
    }
}

pub(super) fn udp_ips_for_bind(
    host_bind: IpAddr,
    guest_ipv4: Option<Ipv4Addr>,
    guest_ipv6: Option<Ipv6Addr>,
    gateway_ipv4: Option<Ipv4Addr>,
    gateway_ipv6: Option<Ipv6Addr>,
) -> Option<(IpAddr, IpAddr)> {
    match host_bind {
        IpAddr::V4(_) => Some((IpAddr::V4(guest_ipv4?), IpAddr::V4(gateway_ipv4?))),
        IpAddr::V6(_) => Some((IpAddr::V6(guest_ipv6?), IpAddr::V6(gateway_ipv6?))),
    }
}

fn resolve_udp_guest_peer(
    host_peer: SocketAddr,
    gateway_ip: IpAddr,
    peers: &mut PublishedUdpPeers,
    ephemeral_port: &AtomicU16,
    names: impl FnOnce() -> Arc<[String]>,
) -> Option<SocketAddr> {
    let now = Instant::now();

    if let Some(peer) = peers.host_to_guest.get_mut(&host_peer) {
        peer.last_seen = now;
        return Some(peer.guest_addr);
    }

    let guest_addr = (0..UDP_EPHEMERAL_PORT_COUNT).find_map(|_| {
        let candidate = SocketAddr::new(gateway_ip, next_ephemeral_port(ephemeral_port));
        if !peers.guest_to_host.contains_key(&candidate) {
            Some(candidate)
        } else {
            None
        }
    })?;

    peers.host_to_guest.insert(
        host_peer,
        PublishedUdpPeer {
            names: names(),
            guest_addr,
            last_seen: now,
        },
    );
    peers.guest_to_host.insert(guest_addr, host_peer);
    Some(guest_addr)
}

fn cleanup_udp_peer_mappings(peers: &mut PublishedUdpPeers, now: Instant) {
    peers
        .host_to_guest
        .retain(|_, peer| now.duration_since(peer.last_seen) <= UDP_PEER_TIMEOUT);
    let host_to_guest = &peers.host_to_guest;
    peers
        .guest_to_host
        .retain(|_, host_peer| host_to_guest.contains_key(host_peer));
}

fn next_ephemeral_port(ephemeral_port: &AtomicU16) -> u16 {
    loop {
        let port = ephemeral_port.fetch_add(1, Ordering::Relaxed);
        if port == 0 || port < UDP_EPHEMERAL_PORT_START {
            ephemeral_port.store(UDP_EPHEMERAL_PORT_START, Ordering::Relaxed);
            continue;
        }
        return port;
    }
}

fn inject_udp_datagram_to_guest(
    peer: SocketAddr,
    guest_dst: SocketAddr,
    payload: &[u8],
    shared: &SharedState,
    gateway_mac: EthernetAddress,
    guest_mac: EthernetAddress,
) {
    let Some(frame) = construct_udp_response(peer, guest_dst, payload, gateway_mac, guest_mac)
    else {
        tracing::debug!(
            peer = %peer,
            guest = %guest_dst,
            "published UDP datagram dropped because address families differ",
        );
        return;
    };

    if !shared.push_rx_frame_and_wake(frame) {
        tracing::debug!("published UDP datagram dropped because rx_ring is full");
    }
}

/// Try to queue guest data for the host relay, returning it when backpressured.
fn try_send_to_host_relay(to_host: &mpsc::Sender<Bytes>, data: Bytes) -> Result<(), Bytes> {
    to_host.try_send(data).map_err(|err| err.into_inner())
}

/// Bridges a host TCP stream to smoltcp channels, closing each direction independently.
async fn inbound_relay_task(
    stream: TcpStream,
    mut to_host_rx: mpsc::Receiver<Bytes>,
    from_host_tx: mpsc::Sender<Bytes>,
    shared: Arc<SharedState>,
) -> std::io::Result<()> {
    let (mut rx, mut tx) = stream.into_split();
    let mut buf = vec![0u8; RELAY_BUF_SIZE];
    let mut from_host_tx = Some(from_host_tx);
    let mut guest_eof = false;

    loop {
        tokio::select! {
            // smoltcp → host: data from guest arrives via channel.
            data = to_host_rx.recv(), if !guest_eof => {
                match data {
                    Some(bytes) => {
                        // Wake as soon as recv frees channel capacity. Waiting
                        // for the host write can stall the poll loop behind a slow
                        // host client.
                        shared.proxy_wake.wake();
                        if let Err(e) = write_host_response(&mut tx, &bytes).await {
                            tracing::debug!(error = %e, "write to host client failed");
                            break;
                        }
                    }
                    None => {
                        guest_eof = true;
                        if tx.shutdown().await.is_err() || from_host_tx.is_none() {
                            break;
                        }
                    }
                }
            }

            // host → smoltcp: data from host client to write to guest.
            result = rx.read(&mut buf), if from_host_tx.is_some() => {
                match result {
                    Ok(0) => {
                        from_host_tx = None;
                        shared.proxy_wake.wake();
                        if guest_eof {
                            break;
                        }
                    }
                    Ok(n) => {
                        let data = Bytes::copy_from_slice(&buf[..n]);
                        let Some(from_host_tx) = &from_host_tx else {
                            break;
                        };
                        if from_host_tx.send(data).await.is_err() {
                            break;
                        }
                        shared.proxy_wake.wake();
                    }
                    Err(e) => {
                        tracing::debug!(error = %e, "read from host client failed");
                        break;
                    }
                }
            }

            // The poll loop dropped the relay (e.g. guest reset), so the
            // guest connection is gone. Stop waiting on an idle host.
            _ = async { from_host_tx.as_ref().unwrap().closed().await }, if from_host_tx.is_some() => {
                break;
            }
        }
    }

    Ok(())
}

/// Bound each stalled write, renewing the deadline whenever bytes reach the host socket.
async fn write_host_response(tx: &mut OwnedWriteHalf, mut bytes: &[u8]) -> std::io::Result<()> {
    while !bytes.is_empty() {
        let written = tokio::time::timeout(HOST_WRITE_IDLE_TIMEOUT, tx.write(bytes))
            .await
            .map_err(|_| {
                std::io::Error::new(
                    ErrorKind::TimedOut,
                    "published-port response write stalled for 30 seconds",
                )
            })??;

        if written == 0 {
            return Err(ErrorKind::WriteZero.into());
        }
        bytes = &bytes[written..];
    }

    Ok(())
}

/// Write data from the host relay channel to the smoltcp socket.
fn write_host_data(socket: &mut tcp::Socket<'_>, relay: &mut InboundRelay) {
    // First, try to finish writing any pending partial data.
    if let Some((data, offset)) = &mut relay.write_buf {
        if socket.can_send() {
            match socket.send_slice(&data[*offset..]) {
                Ok(written) => {
                    *offset += written;
                    if *offset >= data.len() {
                        relay.write_buf = None;
                    }
                }
                Err(_) => return,
            }
        } else {
            return;
        }
    }

    // Then drain the channel.
    while relay.write_buf.is_none() {
        match relay.from_host.try_recv() {
            Ok(data) => {
                if socket.can_send() {
                    match socket.send_slice(&data) {
                        Ok(written) if written < data.len() => {
                            relay.write_buf = Some((data, written));
                        }
                        Err(_) => {
                            relay.write_buf = Some((data, 0));
                        }
                        _ => {}
                    }
                } else {
                    relay.write_buf = Some((data, 0));
                }
            }
            Err(_) => break,
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use smoltcp::iface::Config;
    use smoltcp::phy::{Loopback, Medium};
    use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
    use smoltcp::wire::{IpAddress, IpCidr};

    use super::*;
    use crate::policy::NetworkPolicy;

    const TEST_GUEST_PORT: u16 = 8080;

    /// Host-side gateway/guest addressing for a published-port listener test.
    const TEST_GUEST_IPV4: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
    const TEST_GATEWAY_IPV4: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);

    /// Simulated time each harness step advances the smoltcp clock.
    const STEP_MILLIS: u64 = 50;

    /// Step budget for data and EOF to cross the relay: 5 s of simulated
    /// time, below smoltcp's 10 s TIME-WAIT. A FIN that only reaches the
    /// host once TIME-WAIT expires and the relay is dropped must fail.
    const PROMPT_STEPS: usize = 100;

    /// Tiny real host TCP windows can take seconds to reopen and drain on Linux.
    /// Use 1 ms simulated steps so this wait stays below guest TIME-WAIT expiry.
    const HOST_DRAIN_STEPS: usize = 5000;

    /// Step budget for relay cleanup, which may wait out TIME-WAIT.
    const CLEANUP_STEPS: usize = 2000;

    /// Exercises the real relay with a loopback smoltcp guest and a host TCP client.
    struct Harness {
        device: Loopback,
        iface: Interface,
        sockets: SocketSet<'static>,
        publisher: PortPublisher,
        guest: SocketHandle,
        shared: Arc<SharedState>,
        now: SmolInstant,
        periodic_cleanup: bool,
        step_millis: u64,
    }

    impl Harness {
        fn new() -> Self {
            Self::with_tcp_nagle(false)
        }

        fn with_tcp_nagle(tcp_nagle: bool) -> Self {
            let mut device = Loopback::new(Medium::Ethernet);
            let config = Config::new(EthernetAddress([0x02, 0, 0, 0, 0, 1]).into());
            let mut iface = Interface::new(config, &mut device, SmolInstant::from_millis(0));
            iface.update_ip_addrs(|addrs| {
                addrs
                    .push(IpCidr::new(IpAddress::v4(127, 0, 0, 1), 8))
                    .unwrap();
            });

            let mut sockets = SocketSet::new(vec![]);
            let mut guest = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0u8; TCP_RX_BUF_SIZE]),
                tcp::SocketBuffer::new(vec![0u8; TCP_TX_BUF_SIZE]),
            );
            guest.listen(TEST_GUEST_PORT).unwrap();
            let guest = sockets.add(guest);

            let (inbound_tx, inbound_rx) = inbound_channel(NonZeroUsize::new(256), 1, 2);
            let publisher = PortPublisher {
                _listeners: PortPublisherHandle::default(),
                network_policy: NetworkPolicyHandle::new(NetworkPolicy::allow_all()),
                inbound_rx,
                pending_inbound: None,
                _inbound_tx: inbound_tx,
                connections: Vec::new(),
                guest_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                guest_ipv4: Some(Ipv4Addr::LOCALHOST),
                guest_ipv6: None,
                ephemeral_port: Arc::new(AtomicU16::new(UDP_EPHEMERAL_PORT_START)),
                max_inbound: NonZeroUsize::new(256),
                time_wait: VecDeque::new(),

                tcp_ports: HashSet::new(),
                last_capacity_warning: None,
                udp_routes: Arc::new(Mutex::new(HashMap::new())),
            };

            Self {
                device,
                iface,
                sockets,
                publisher,
                guest,
                shared: Arc::new(SharedState::builder(4).tcp_nagle(tcp_nagle).build()),
                now: SmolInstant::from_millis(0),
                periodic_cleanup: true,
                step_millis: STEP_MILLIS,
            }
        }

        /// Queues a connection for the publisher and returns the host client end.
        async fn connect_host(&mut self) -> TcpStream {
            self.connect_host_with_send_buffer(None).await
        }

        async fn connect_host_with_send_buffer(&mut self, send_buffer: Option<usize>) -> TcpStream {
            self.connect_host_on_port(TEST_GUEST_PORT, send_buffer)
                .await
        }

        async fn connect_host_on_port(
            &mut self,
            guest_port: u16,
            send_buffer: Option<usize>,
        ) -> TcpStream {
            let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .await
                .unwrap();
            let client = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            if let Some(size) = send_buffer {
                socket2::SockRef::from(&stream)
                    .set_send_buffer_size(size)
                    .unwrap();
                socket2::SockRef::from(&client)
                    .set_recv_buffer_size(size)
                    .unwrap();
            }
            assert!(
                queue_inbound_connection(
                    &self.publisher._inbound_tx,
                    InboundConnection {
                        stream,
                        guest_port,
                        deadline: self
                            .publisher
                            .max_inbound
                            .map(|_| Instant::now() + INBOUND_QUEUE_TIMEOUT),
                        permit: None,
                    },
                    &self.shared,
                )
                .await
            );
            client
        }

        /// One poll-loop pass, then give the relay tasks time to run.
        async fn step(&mut self) {
            self.now += SmolDuration::from_millis(self.step_millis);
            self.iface
                .poll(self.now, &mut self.device, &mut self.sockets);
            self.publisher.accept_inbound(
                &mut self.iface,
                &mut self.sockets,
                &self.shared,
                &tokio::runtime::Handle::current(),
            );
            self.publisher.relay_data(&mut self.sockets);
            self.iface
                .poll(self.now, &mut self.device, &mut self.sockets);
            if self.periodic_cleanup {
                self.publisher.cleanup_closed(&mut self.sockets);
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }

        async fn run_until(
            &mut self,
            what: &str,
            max_steps: usize,
            mut done: impl FnMut(&mut Self) -> bool,
        ) {
            for _ in 0..max_steps {
                if done(self) {
                    return;
                }
                self.step().await;
            }
            panic!("timed out waiting for {what}");
        }

        fn guest(&mut self) -> &mut tcp::Socket<'static> {
            self.sockets.get_mut::<tcp::Socket>(self.guest)
        }

        fn guest_recv(&mut self, buf: &mut Vec<u8>) {
            let guest = self.guest();
            while guest.can_recv() {
                guest
                    .recv(|data| {
                        buf.extend_from_slice(data);
                        (data.len(), ())
                    })
                    .unwrap();
            }
        }

        async fn wait_for_guest_accept(&mut self) {
            self.run_until("guest to accept the connection", PROMPT_STEPS, |h| {
                !matches!(
                    h.guest().state(),
                    tcp::State::Listen | tcp::State::SynReceived
                )
            })
            .await;
        }

        async fn guest_recv_to_eof(&mut self) -> Vec<u8> {
            let mut buf = Vec::new();
            self.run_until("guest to receive EOF", PROMPT_STEPS, |h| {
                h.guest_recv(&mut buf);
                !h.guest().may_recv()
            })
            .await;
            buf
        }

        async fn assert_relays_cleaned_up(&mut self) {
            self.run_until("publisher to drop the relay", CLEANUP_STEPS, |h| {
                h.publisher.connections.is_empty() && h.publisher.time_wait.is_empty()
            })
            .await;
            assert_eq!(
                self.sockets.iter().count(),
                1,
                "only the guest socket should remain"
            );
            // Each relay task holds a clone of the shared state; the count
            // drops back to one only once the task has returned.
            self.run_until("relay task to exit", PROMPT_STEPS, |h| {
                Arc::strong_count(&h.shared) == 1
            })
            .await;
        }
    }

    fn spawn_read_to_end(mut client: TcpStream) -> tokio::task::JoinHandle<Vec<u8>> {
        tokio::spawn(async move {
            let mut body = Vec::new();
            client.read_to_end(&mut body).await.unwrap();
            body
        })
    }

    #[tokio::test]
    async fn ingress_domain_admission_survives_dns_expiry() {
        use crate::netstack::shared::ResolvedHostnameFamily;
        use crate::policy::{Destination, Rule};

        let mut harness = Harness::new();
        let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert!(harness.shared.cache_resolved_hostname(
            "peer.example",
            ResolvedHostnameFamily::Ipv4,
            [peer],
            Duration::from_millis(100),
        ));
        let mut client = harness.connect_host().await;
        harness.wait_for_guest_accept().await;
        let mut policy = NetworkPolicy::none();
        policy.rules.push(Rule::allow_ingress(Destination::Domain(
            "peer.example".parse().unwrap(),
        )));
        let policy = Arc::new(policy);
        harness
            .publisher
            .revoke_denied(&mut harness.sockets, &policy, &harness.shared);
        assert!(harness.guest().is_active());

        tokio::time::sleep(Duration::from_millis(110)).await;
        assert!(
            !harness
                .shared
                .any_resolved_hostname(peer, |name| name == "peer.example")
        );
        harness.publisher.revoke_denied(
            &mut harness.sockets,
            &Arc::new((*policy).clone()),
            &harness.shared,
        );
        client.write_all(b"still admitted").await.unwrap();
        let mut received = Vec::new();
        harness
            .run_until("admitted traffic after DNS expiry", PROMPT_STEPS, |h| {
                h.guest_recv(&mut received);
                received == b"still admitted"
            })
            .await;
    }

    #[tokio::test]
    async fn policy_revocation_closes_denied_inbound_connections_on_both_sides() {
        let mut harness = Harness::new();
        let mut client = harness.connect_host().await;
        harness.wait_for_guest_accept().await;

        // Replacing the policy with another allowing policy keeps traffic flowing.
        harness.publisher.revoke_denied(
            &mut harness.sockets,
            &Arc::new(NetworkPolicy::allow_all()),
            &harness.shared,
        );
        client.write_all(b"still allowed").await.unwrap();
        let mut received = Vec::new();
        harness
            .run_until("allowed payload", PROMPT_STEPS, |h| {
                h.guest_recv(&mut received);
                received == b"still allowed"
            })
            .await;

        harness.publisher.revoke_denied(
            &mut harness.sockets,
            &Arc::new(NetworkPolicy::none()),
            &harness.shared,
        );
        harness
            .run_until("guest reset", PROMPT_STEPS, |h| !h.guest().is_active())
            .await;
        let mut byte = [0];
        let result = tokio::time::timeout(Duration::from_secs(2), client.read(&mut byte))
            .await
            .expect("the denied host socket stayed open");
        assert!(
            matches!(result, Ok(0) | Err(_)),
            "denied traffic reached the host"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn exited_host_relay_drains_slow_guest_and_times_out_only_when_stalled() {
        use crate::tcp::test_support::TestNetwork;

        for stalled in [false, true] {
            let mut network = TestNetwork::new(false);
            let mut publisher = PortPublisher::with_live_controls(
                BoundPublishedPorts::default(),
                PortPublisherHandle::default(),
                None,
                Some(Ipv4Addr::new(10, 0, 0, 1)),
                None,
                [2, 0, 0, 0, 0, 1],
                [2, 0, 0, 0, 0, 2],
                NetworkPolicyHandle::new(NetworkPolicy::default()),
                Arc::new(SharedState::new(4)),
                &tokio::runtime::Handle::current(),
            );
            let mut socket = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0; TCP_RX_BUF_SIZE]),
                tcp::SocketBuffer::new(vec![0; TCP_TX_BUF_SIZE]),
            );
            socket
                .connect(
                    network.iface.context(),
                    (smoltcp::wire::IpAddress::v4(10, 0, 0, 1), 12345),
                    (smoltcp::wire::IpAddress::v4(10, 0, 0, 2), 8099),
                )
                .unwrap();
            let handle = network.sockets.add(socket);
            let (to_host, from_guest) = mpsc::channel(CHANNEL_CAPACITY);
            let (from_host, to_guest) = mpsc::channel(CHANNEL_CAPACITY);
            publisher.connections.push(InboundRelay {
                handle,
                _permit: None,
                peer: "127.0.0.1:12345".parse().unwrap(),
                guest_port: 80,
                checked_policy: publisher.network_policy.load(),
                names: Arc::from([]),
                task: None,
                host_finished: Arc::new(AtomicBool::new(true)),
                to_host: Some(to_host),
                read_buf: None,
                from_host: to_guest,
                write_buf: None,
                deferred_close: DeferredClose::default(),
            });
            for _ in 0..16 {
                network.poll();
            }
            assert_eq!(network.guest_state(), tcp::State::Established);

            let payload: Vec<u8> = (0..262144).map(|i| (i % 251) as u8).collect();
            for chunk in payload.chunks(16384) {
                from_host.try_send(Bytes::copy_from_slice(chunk)).unwrap();
            }
            drop(from_host);
            drop(from_guest);

            network
                .check_drain(|sockets| publisher.relay_data(sockets), &payload, stalled)
                .await;
        }
    }

    /// Admission reclaims a completed flow even before the periodic cleanup tick.
    #[tokio::test]
    async fn closed_connection_is_reclaimed_before_admission() {
        let mut h = Harness::new();
        h.periodic_cleanup = false;
        h.publisher.max_inbound = NonZeroUsize::new(1);
        let first = h.connect_host().await;
        h.wait_for_guest_accept().await;
        h.guest().send_slice(b"done").unwrap();
        h.guest().close();
        let reader = spawn_read_to_end(first);
        h.run_until("response", PROMPT_STEPS, |_| reader.is_finished())
            .await;
        assert_eq!(reader.await.unwrap(), b"done");
        h.run_until("publisher close", PROMPT_STEPS, |h| {
            h.publisher.connections.iter().any(|relay| {
                h.sockets.get::<tcp::Socket>(relay.handle).state() == tcp::State::Closed
            })
        })
        .await;

        // Use another guest listener: the first guest itself is in TIME-WAIT.
        let mut guest = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; TCP_RX_BUF_SIZE]),
            tcp::SocketBuffer::new(vec![0; TCP_TX_BUF_SIZE]),
        );
        guest.listen(TEST_GUEST_PORT).unwrap();
        h.guest = h.sockets.add(guest);
        let mut second = h.connect_host().await;
        second.write_all(b"next request").await.unwrap();
        second.shutdown().await.unwrap();
        h.wait_for_guest_accept().await;
        assert_eq!(h.guest_recv_to_eof().await, b"next request");
    }

    /// Completed host-first closes must not consume the active connection budget.
    #[tokio::test]
    async fn time_wait_does_not_block_the_next_published_connection() {
        let mut h = Harness::new();
        h.publisher.max_inbound = NonZeroUsize::new(1);
        let mut first = h.connect_host().await;
        h.wait_for_guest_accept().await;
        first.shutdown().await.unwrap();
        assert!(h.guest_recv_to_eof().await.is_empty());
        h.guest().send_slice(b"first response").unwrap();
        h.guest().close();
        let reader = spawn_read_to_end(first);
        h.run_until("first response", PROMPT_STEPS, |_| reader.is_finished())
            .await;
        assert_eq!(reader.await.unwrap(), b"first response");
        h.run_until("guest close", PROMPT_STEPS, |h| {
            h.guest().state() == tcp::State::Closed
        })
        .await;
        assert!(h.sockets.iter().any(|(_, socket)| {
            matches!(socket, smoltcp::socket::Socket::Tcp(socket) if socket.state() == tcp::State::TimeWait)
        }));

        h.guest().listen(TEST_GUEST_PORT).unwrap();
        let mut second = h.connect_host().await;
        second.write_all(b"next request").await.unwrap();
        second.shutdown().await.unwrap();
        h.wait_for_guest_accept().await;
        assert_eq!(h.guest_recv_to_eof().await, b"next request");
        h.guest().send_slice(b"second response").unwrap();
        h.guest().close();
        let reader = spawn_read_to_end(second);
        h.run_until("second response", PROMPT_STEPS, |_| reader.is_finished())
            .await;
        assert_eq!(reader.await.unwrap(), b"second response");
    }

    /// Retention stays bounded during churn, while every completed response arrives intact.
    #[tokio::test]
    async fn time_wait_queue_evicts_oldest_after_responses_drain() {
        let mut h = Harness::new();
        h.publisher.max_inbound = NonZeroUsize::new(1);
        // Complete enough connections to overflow the real retention bound
        // without advancing simulated time past the shutdown timer.
        h.step_millis = 1;
        let mut finished = Vec::new();
        for i in 0..MAX_RETAINED_INBOUND_TCP_CONNECTIONS + 3 {
            if i > 0 {
                h.guest().listen(TEST_GUEST_PORT).unwrap();
            }
            let mut client = h.connect_host().await;
            h.wait_for_guest_accept().await;
            let handle = h.publisher.connections[0].handle;
            client.shutdown().await.unwrap();
            assert!(h.guest_recv_to_eof().await.is_empty());
            let response = vec![i as u8; 32768];
            h.guest().send_slice(&response).unwrap();
            h.guest().close();
            let reader = spawn_read_to_end(client);
            h.run_until("complete response", PROMPT_STEPS, |_| reader.is_finished())
                .await;
            assert_eq!(reader.await.unwrap(), response);
            h.run_until("finished connection", PROMPT_STEPS, |h| {
                h.publisher.connections.is_empty() && h.guest().state() == tcp::State::Closed
            })
            .await;
            finished.push(handle);
            let expected = &finished[finished
                .len()
                .saturating_sub(MAX_RETAINED_INBOUND_TCP_CONNECTIONS)..];
            assert_eq!(
                h.publisher.time_wait.iter().copied().collect::<Vec<_>>(),
                expected
            );
            assert_eq!(h.sockets.iter().count(), 1 + expected.len());
        }
    }

    /// A finished guest cannot bypass admission while its response is blocked on the host.
    #[tokio::test]
    async fn time_wait_keeps_slow_host_response_in_the_active_budget() {
        let mut h = Harness::new();
        h.step_millis = 1;
        h.publisher.max_inbound = NonZeroUsize::new(1);
        let mut client = h.connect_host_with_send_buffer(Some(4096)).await;
        h.wait_for_guest_accept().await;
        client.shutdown().await.unwrap();
        assert!(h.guest_recv_to_eof().await.is_empty());
        let response = vec![42; 256 * 1024];
        let mut written = 0;
        h.run_until("guest response queued", PROMPT_STEPS, |h| {
            if h.guest().can_send() {
                written += h.guest().send_slice(&response[written..]).unwrap();
            }
            written == response.len()
        })
        .await;
        h.guest().close();
        h.run_until("guest shutdown", PROMPT_STEPS, |h| {
            h.guest().state() == tcp::State::Closed
        })
        .await;
        assert_eq!(h.publisher.connections.len(), 1);
        assert!(h.publisher.time_wait.is_empty());
        // Expiring TCP shutdown state must not free a still-blocked host relay.
        h.now += SmolDuration::from_secs(11);
        h.step().await;
        assert_eq!(h.publisher.connections.len(), 1);
        let mut waiting = h.connect_host().await;
        h.step().await;
        assert_eq!(h.shared.inbound_tcp_rejected(), 0);
        assert_eq!(h.publisher.connections.len(), 1);
        h.publisher.pending_inbound.as_mut().unwrap().deadline = Some(Instant::now());
        h.step().await;
        let mut byte = [0];
        let error = tokio::time::timeout(Duration::from_secs(1), waiting.read(&mut byte))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
        let reader = spawn_read_to_end(client);
        h.run_until("host response drained", HOST_DRAIN_STEPS, |_| {
            reader.is_finished()
        })
        .await;
        assert_eq!(reader.await.unwrap(), response);
        h.run_until("active budget released", PROMPT_STEPS, |h| {
            h.publisher.connections.is_empty()
        })
        .await;
    }

    /// Continuing write progress keeps a slow response alive beyond the idle timeout.
    #[tokio::test]
    async fn host_response_progress_renews_the_write_deadline() {
        let mut h = Harness::new();
        h.step_millis = 1;
        let mut client = h.connect_host_with_send_buffer(Some(4096)).await;
        h.wait_for_guest_accept().await;
        client.shutdown().await.unwrap();
        assert!(h.guest_recv_to_eof().await.is_empty());

        // Each pause is shorter than the timeout, but their total exceeds it.
        for value in [41, 42] {
            let response = vec![value; 256 * 1024];
            let mut written = 0;
            h.run_until("response queued", PROMPT_STEPS, |h| {
                if h.guest().can_send() {
                    written += h.guest().send_slice(&response[written..]).unwrap();
                }
                written == response.len()
            })
            .await;
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(20)).await;
            tokio::time::resume();

            let reader = tokio::spawn(async move {
                let mut received = vec![0; response.len()];
                client.read_exact(&mut received).await.unwrap();
                assert_eq!(received, response);
                client
            });
            h.run_until(
                "response delivered after write progress",
                HOST_DRAIN_STEPS,
                |_| reader.is_finished(),
            )
            .await;
            client = reader.await.unwrap();
        }
        h.guest().close();
        let reader = spawn_read_to_end(client);
        h.run_until("response EOF", PROMPT_STEPS, |_| reader.is_finished())
            .await;
        assert!(reader.await.unwrap().is_empty());
    }

    /// A host that stops reading cannot pin the published-port budget forever.
    #[tokio::test]
    async fn stalled_host_response_releases_the_active_budget() {
        let mut h = Harness::new();
        h.publisher.max_inbound = NonZeroUsize::new(1);
        let mut client = h.connect_host_with_send_buffer(Some(4096)).await;
        h.wait_for_guest_accept().await;
        client.shutdown().await.unwrap();
        assert!(h.guest_recv_to_eof().await.is_empty());
        let response = vec![42; 256 * 1024];
        let mut written = 0;
        h.run_until("guest response queued", PROMPT_STEPS, |h| {
            if h.guest().can_send() {
                written += h.guest().send_slice(&response[written..]).unwrap();
            }
            written == response.len()
        })
        .await;
        h.guest().close();
        h.run_until("guest shutdown", PROMPT_STEPS, |h| {
            h.guest().state() == tcp::State::Closed
        })
        .await;
        assert_eq!(h.publisher.connections.len(), 1);

        // Keep the client open without reading, past both shutdown and drain deadlines.
        h.now += SmolDuration::from_secs(31);
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(31)).await;
        tokio::time::resume();
        h.run_until("stalled response to release admission", PROMPT_STEPS, |h| {
            h.publisher.connections.is_empty()
        })
        .await;

        h.guest().listen(TEST_GUEST_PORT).unwrap();
        let mut next = h.connect_host().await;
        next.write_all(b"next request").await.unwrap();
        next.shutdown().await.unwrap();
        h.wait_for_guest_accept().await;
        assert_eq!(h.guest_recv_to_eof().await, b"next request");
        drop(client);
    }

    #[tokio::test]
    async fn unlimited_handoff_waits_for_space_instead_of_resetting() {
        let mut h = Harness::new();
        h.publisher.set_limit(None);
        let _first = h.connect_host().await;
        let first = h.publisher.inbound_rx.try_recv().unwrap();
        let mut second_client = h.connect_host().await;
        let second = h.publisher.inbound_rx.try_recv().unwrap();
        h.publisher._inbound_tx.try_send_for_test(first);

        let sender = h.publisher._inbound_tx.clone();
        let shared = h.shared.clone();
        let mut handoff =
            tokio::spawn(async move { queue_inbound_connection(&sender, second, &shared).await });
        assert!(
            tokio::time::timeout(Duration::from_millis(25), &mut handoff)
                .await
                .is_err()
        );
        assert_eq!(h.shared.inbound_tcp_rejected(), 0);

        // Space becoming available must complete the blocked handoff without
        // resetting the client or assigning an active-slot admission deadline.
        let _first = h.publisher.inbound_rx.try_recv().unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(1), handoff)
                .await
                .unwrap()
                .unwrap()
        );
        let mut admitted = h.publisher.inbound_rx.try_recv().unwrap();
        assert!(admitted.deadline.is_none());
        second_client.write_all(b"still connected").await.unwrap();
        let mut payload = [0; 15];
        admitted.stream.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"still connected");
        assert_eq!(h.shared.inbound_tcp_rejected(), 0);
    }

    #[tokio::test]
    async fn capped_admission_rejects_expired_waits_even_when_a_slot_is_free() {
        let mut h = Harness::new();
        h.publisher.set_limit(NonZeroUsize::new(1));
        let mut client = h.connect_host().await;
        let mut expired = h.publisher.inbound_rx.try_recv().unwrap();
        expired.deadline = Some(Instant::now());
        h.publisher._inbound_tx.try_send_for_test(expired);

        h.step().await;

        let mut byte = [0];
        let error = tokio::time::timeout(Duration::from_secs(1), client.read(&mut byte))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ConnectionReset);
        assert!(h.publisher.connections.is_empty());
        assert_eq!(h.shared.inbound_tcp_rejected(), 1);
    }

    #[tokio::test]
    async fn inbound_limit_waits_without_resetting_the_client() {
        let mut h = Harness::new();
        h.publisher.set_limit(NonZeroUsize::new(1));
        let active = h.connect_host().await;
        h.wait_for_guest_accept().await;
        let active_guest = h.guest;

        let mut listeners = Vec::new();
        for port in [8081, 8082] {
            let mut guest = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0; TCP_RX_BUF_SIZE]),
                tcp::SocketBuffer::new(vec![0; TCP_TX_BUF_SIZE]),
            );
            guest.listen(port).unwrap();
            listeners.push(h.sockets.add(guest));
        }
        let socket_count = h.sockets.iter().count();
        let mut waiting = h.connect_host_on_port(8081, None).await;
        waiting.write_all(b"queued request").await.unwrap();
        waiting.shutdown().await.unwrap();
        h.step().await;
        let _last = h.connect_host_on_port(8082, None).await;
        h.step().await;

        assert_eq!(h.shared.inbound_tcp_rejected(), 0);
        assert_eq!(h.publisher.connections.len(), 1);
        assert_eq!(h.sockets.iter().count(), socket_count);
        assert_eq!(
            h.sockets.get::<tcp::Socket>(listeners[0]).state(),
            tcp::State::Listen
        );
        assert_eq!(
            h.sockets.get::<tcp::Socket>(listeners[1]).state(),
            tcp::State::Listen
        );

        // Release the active slot. Queued clients on different ports share FIFO
        // admission, and the first client's write-half close must preserve its reply.
        reject_with_rst(&active);
        drop(active);
        h.sockets.get_mut::<tcp::Socket>(active_guest).abort();
        h.guest = listeners[0];
        h.wait_for_guest_accept().await;
        assert_eq!(h.guest_recv_to_eof().await, b"queued request");
        assert_eq!(
            h.sockets.get::<tcp::Socket>(listeners[1]).state(),
            tcp::State::Listen
        );

        h.guest().send_slice(b"queued response").unwrap();
        h.guest().close();
        let response = tokio::spawn(async move {
            let mut response = Vec::new();
            waiting.read_to_end(&mut response).await.unwrap();
            response
        });
        h.run_until("queued response", PROMPT_STEPS, |_| response.is_finished())
            .await;
        assert_eq!(response.await.unwrap(), b"queued response");

        h.guest = listeners[1];
        h.wait_for_guest_accept().await;
        assert_eq!(h.shared.inbound_tcp_rejected(), 0);
    }

    /// A cold burst can occupy active capacity plus the full waiting allowance.
    #[tokio::test]
    async fn cold_burst_uses_active_slots_before_exhausting_the_waiting_budget() {
        let mut h = Harness::new();
        h.publisher = PortPublisher::with_live_controls(
            BoundPublishedPorts::default(),
            PortPublisherHandle::default(),
            Some(ConnectionLimit::from(1)),
            Some(Ipv4Addr::LOCALHOST),
            None,
            [2, 0, 0, 0, 0, 1],
            [2, 0, 0, 0, 0, 2],
            NetworkPolicyHandle::new(NetworkPolicy::default()),
            h.shared.clone(),
            &tokio::runtime::Handle::current(),
        );

        // Accept the whole burst before the poll loop has admitted any client.
        let mut clients = Vec::new();
        for i in 0..1025 {
            let port = if i == 0 { TEST_GUEST_PORT } else { 8081 };
            clients.push(h.connect_host_on_port(port, None).await);
        }
        assert_eq!(h.shared.inbound_tcp_rejected(), 0);
        h.wait_for_guest_accept().await;
        assert_eq!(h.publisher.connections.len(), 1);

        // Active connections must continue to hold their share of the budget.
        let mut overflow = h.connect_host().await;
        let mut byte = [0];
        let error = tokio::time::timeout(Duration::from_secs(1), overflow.read(&mut byte))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ConnectionReset);
        assert_eq!(h.shared.inbound_tcp_rejected(), 1);
        assert_eq!(h.guest().state(), tcp::State::Established);

        // Expiring a waiting client releases room without disturbing the live flow.
        h.publisher.pending_inbound.as_mut().unwrap().deadline = Some(Instant::now());
        h.step().await;
        assert_eq!(h.shared.inbound_tcp_rejected(), 2);
        let _replacement = h.connect_host_on_port(8081, None).await;
        assert_eq!(h.shared.inbound_tcp_rejected(), 2);
        assert_eq!(h.publisher.connections.len(), 1);
        assert_eq!(h.guest().state(), tcp::State::Established);

        // Reclaiming a finished relay also releases its accepted-connection permit.
        reject_with_rst(&clients[0]);
        h.guest().abort();
        let mut next_guest = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; TCP_RX_BUF_SIZE]),
            tcp::SocketBuffer::new(vec![0; TCP_TX_BUF_SIZE]),
        );
        next_guest.listen(8081).unwrap();
        h.guest = h.sockets.add(next_guest);
        h.wait_for_guest_accept().await;
        let _replacement = h.connect_host_on_port(8081, None).await;
        assert_eq!(h.shared.inbound_tcp_rejected(), 2);
        assert_eq!(h.publisher.connections.len(), 1);
        let _overflow = h.connect_host().await;
        assert_eq!(h.shared.inbound_tcp_rejected(), 3);
    }

    #[tokio::test]
    async fn raising_inbound_limit_expands_shared_budget_above_boot_cap() {
        let mut h = Harness::new();
        h.publisher = PortPublisher::with_live_controls(
            BoundPublishedPorts::default(),
            PortPublisherHandle::default(),
            Some(ConnectionLimit::from(1)),
            Some(Ipv4Addr::LOCALHOST),
            None,
            [2, 0, 0, 0, 0, 1],
            [2, 0, 0, 0, 0, 2],
            NetworkPolicyHandle::new(NetworkPolicy::default()),
            h.shared.clone(),
            &tokio::runtime::Handle::current(),
        );

        let mut clients = Vec::new();
        for i in 0..1025 {
            let port = if i == 0 { TEST_GUEST_PORT } else { 8081 };
            clients.push(h.connect_host_on_port(port, None).await);
        }
        assert_eq!(h.shared.inbound_tcp_rejected(), 0);

        // At boot cap (1 + 1024 = 1025), the next client is rejected.
        let mut overflow = h.connect_host_on_port(8081, None).await;
        let mut byte = [0];
        let error = tokio::time::timeout(Duration::from_secs(1), overflow.read(&mut byte))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ConnectionReset);
        assert_eq!(h.shared.inbound_tcp_rejected(), 1);

        // Raising the cap live expands the shared budget immediately beyond 1025.
        h.publisher.set_limit(NonZeroUsize::new(4096));
        for _ in 0..32 {
            clients.push(h.connect_host_on_port(8081, None).await);
        }
        assert_eq!(h.shared.inbound_tcp_rejected(), 1);

        // Lowering the cap live below current in_use rejects new clients without dropping active ones.
        h.publisher.set_limit(NonZeroUsize::new(1));
        let mut rejected_again = h.connect_host_on_port(8081, None).await;
        let error = tokio::time::timeout(Duration::from_secs(1), rejected_again.read(&mut byte))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ConnectionReset);
        assert_eq!(h.shared.inbound_tcp_rejected(), 2);
    }

    #[tokio::test]
    async fn inbound_queue_rejects_overflow_and_expired_waits_without_touching_live_flows() {
        let mut h = Harness::new();
        h.publisher.set_limit(NonZeroUsize::new(1));
        let _active = h.connect_host().await;
        h.wait_for_guest_accept().await;
        let mut expired = h.connect_host().await;
        h.step().await;
        let _queued = h.connect_host().await;
        let mut overflow = h.connect_host().await;

        let mut byte = [0];
        let error = tokio::time::timeout(Duration::from_secs(1), overflow.read(&mut byte))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ConnectionReset);
        assert_eq!(h.shared.inbound_tcp_rejected(), 1);

        h.publisher.pending_inbound.as_mut().unwrap().deadline = Some(Instant::now());
        assert_eq!(h.publisher.next_deadline_delay(), Some(Duration::ZERO));
        h.step().await;
        let error = tokio::time::timeout(Duration::from_secs(1), expired.read(&mut byte))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ConnectionReset);
        assert_eq!(h.shared.inbound_tcp_rejected(), 2);
        assert_eq!(h.publisher.connections.len(), 1);
        assert_eq!(h.guest().state(), tcp::State::Established);
    }

    #[tokio::test]
    async fn reset_while_queued_releases_the_pending_slot() {
        let mut h = Harness::new();
        h.publisher.set_limit(NonZeroUsize::new(1));
        let _active = h.connect_host().await;
        h.wait_for_guest_accept().await;
        let abandoned = h.connect_host().await;
        h.step().await;

        reject_with_rst(&abandoned);
        drop(abandoned);
        h.run_until("queued reset discarded", PROMPT_STEPS, |h| {
            h.publisher.pending_inbound.is_none()
        })
        .await;

        assert_eq!(h.shared.inbound_tcp_rejected(), 0);
        assert_eq!(h.publisher.connections.len(), 1);
    }

    #[tokio::test]
    async fn dropping_the_publisher_closes_queued_clients() {
        let mut h = Harness::new();
        h.publisher.max_inbound = NonZeroUsize::new(1);
        let _active = h.connect_host().await;
        h.wait_for_guest_accept().await;
        let mut head = h.connect_host().await;
        h.step().await;
        let mut tail = h.connect_host().await;

        drop(h);

        for client in [&mut head, &mut tail] {
            let mut byte = [0];
            let read = tokio::time::timeout(Duration::from_secs(1), client.read(&mut byte))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(read, 0);
        }
    }

    #[tokio::test]
    async fn dropping_the_publisher_stops_an_idle_tcp_listener() {
        let (sender, receiver) = inbound_channel(None, 1, 2);
        drop(receiver);
        let bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let listener = bind_listener(bind_addr, TcpAcceptQueueSize::DEFAULT).unwrap();
        let (_stop, stopped) = oneshot::channel();
        tokio::time::timeout(
            Duration::from_secs(1),
            tcp_listener_task(
                Arc::new(listener),
                TEST_GUEST_PORT,
                Arc::new(Mutex::new(ConnectionLimit::Unlimited)),
                sender,
                NetworkPolicyHandle::new(NetworkPolicy::default()),
                Arc::new(SharedState::new(4)),
                stopped,
            ),
        )
        .await
        .unwrap()
        .unwrap();
    }

    fn published_port(addr: SocketAddr, protocol: PortProtocol) -> PublishedPort {
        PublishedPort {
            host_port: addr.port(),
            guest_port: TEST_GUEST_PORT,
            protocol,
            host_bind: addr.ip(),
        }
    }

    fn bind_published_ports(ports: &[PublishedPort]) -> Result<usize, PublishedPortBindError> {
        BoundPublishedPorts::bind(
            ports,
            TcpAcceptQueueSize::DEFAULT,
            Some(Ipv4Addr::new(10, 0, 0, 1)),
            None,
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            None,
            &tokio::runtime::Handle::current(),
        )
        .map(|bound| bound.ports.len())
    }

    #[tokio::test]
    async fn binding_a_taken_tcp_port_reports_the_conflict() {
        let holder = bind_listener(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            TcpAcceptQueueSize::DEFAULT,
        )
        .unwrap();
        let addr = holder.local_addr().unwrap();

        let error = bind_published_ports(&[published_port(addr, PortProtocol::Tcp)]).unwrap_err();

        assert_eq!(error.bind_addr, addr);
        assert_eq!(error.protocol, "TCP");
        assert_eq!(error.source.kind(), ErrorKind::AddrInUse);
    }

    #[tokio::test]
    async fn binding_a_taken_udp_port_reports_the_conflict() {
        let holder = bind_udp_socket(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let addr = holder.local_addr().unwrap();

        let error = bind_published_ports(&[published_port(addr, PortProtocol::Udp)]).unwrap_err();

        assert_eq!(error.bind_addr, addr);
        assert_eq!(error.protocol, "UDP");
        assert_eq!(error.source.kind(), ErrorKind::AddrInUse);
    }

    #[tokio::test]
    async fn bound_ports_stay_claimed_until_released() {
        let free = bind_listener(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            TcpAcceptQueueSize::DEFAULT,
        )
        .unwrap();
        let addr = free.local_addr().unwrap();
        drop(free);
        let port = published_port(addr, PortProtocol::Tcp);

        let bound = BoundPublishedPorts::bind(
            std::slice::from_ref(&port),
            TcpAcceptQueueSize::DEFAULT,
            Some(Ipv4Addr::new(10, 0, 0, 1)),
            None,
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            None,
            &tokio::runtime::Handle::current(),
        )
        .unwrap();

        let error = bind_published_ports(std::slice::from_ref(&port)).unwrap_err();
        assert_eq!(error.source.kind(), ErrorKind::AddrInUse);

        drop(bound);
        assert_eq!(bind_published_ports(&[port]).unwrap(), 1);
    }

    #[tokio::test]
    async fn binding_without_a_guest_address_claims_nothing() {
        let holder = bind_listener(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            TcpAcceptQueueSize::DEFAULT,
        )
        .unwrap();
        let addr = holder.local_addr().unwrap();

        let bound = BoundPublishedPorts::bind(
            &[published_port(addr, PortProtocol::Tcp)],
            TcpAcceptQueueSize::DEFAULT,
            None,
            None,
            None,
            None,
            &tokio::runtime::Handle::current(),
        )
        .unwrap();

        assert!(bound.ports.is_empty());
    }

    /// Configuration controls admission, including unlimited, without resetting live flows.
    #[tokio::test]
    async fn inbound_limit_controls_live_connections_and_unlimited() {
        for (configured, attempts) in [(Some(1), 3), (Some(3), 4), (Some(0), 3), (None, 257)] {
            let mut h = Harness::new();
            h.publisher = PortPublisher::with_live_controls(
                BoundPublishedPorts::default(),
                PortPublisherHandle::default(),
                configured.map(ConnectionLimit::from),
                Some(Ipv4Addr::LOCALHOST),
                None,
                [2, 0, 0, 0, 0, 1],
                [2, 0, 0, 0, 0, 2],
                NetworkPolicyHandle::new(NetworkPolicy::default()),
                h.shared.clone(),
                &tokio::runtime::Handle::current(),
            );
            let cap = configured.filter(|&value| value != 0);
            let mut clients = Vec::new();
            let mut waiting = Vec::new();
            for i in 0..attempts {
                if i > 0 {
                    h.publisher
                        .ephemeral_port
                        .store(UDP_EPHEMERAL_PORT_START, Ordering::Relaxed);
                    let mut guest = tcp::Socket::new(
                        tcp::SocketBuffer::new(vec![0; TCP_RX_BUF_SIZE]),
                        tcp::SocketBuffer::new(vec![0; TCP_TX_BUF_SIZE]),
                    );
                    guest.listen(TEST_GUEST_PORT).unwrap();
                    h.guest = h.sockets.add(guest);
                }
                let mut client = h.connect_host().await;
                h.step().await;
                if cap.is_some_and(|cap| i >= cap) {
                    waiting.push(client);
                } else {
                    h.wait_for_guest_accept().await;
                    h.guest().send_slice(b"ok").unwrap();
                    let reader = tokio::spawn(async move {
                        let mut response = [0; 2];
                        client.read_exact(&mut response).await.unwrap();
                        assert_eq!(&response, b"ok");
                        client
                    });
                    h.run_until("live response", PROMPT_STEPS, |_| reader.is_finished())
                        .await;
                    clients.push(reader.await.unwrap());
                }
            }
            assert_eq!(clients.len(), cap.unwrap_or(attempts).min(attempts));
            assert_eq!(
                waiting.len(),
                attempts.saturating_sub(cap.unwrap_or(attempts))
            );
            assert_eq!(h.shared.inbound_tcp_rejected(), 0);
        }
    }

    #[tokio::test]
    async fn published_tcp_relay_honors_nagle_override() {
        for nagle in [false, true] {
            let mut h = Harness::with_tcp_nagle(nagle);
            // Freeze the stack clock so the guest's delayed ACK never fires.
            h.step_millis = 0;
            let mut client = h.connect_host().await;
            client.set_nodelay(true).unwrap();
            h.wait_for_guest_accept().await;

            client.write_all(b"first").await.unwrap();
            h.run_until("guest to receive the first write", PROMPT_STEPS, |h| {
                h.guest().recv_queue() == 5
            })
            .await;

            client.write_all(b"second").await.unwrap();
            if nagle {
                let handle = h.publisher.connections[0].handle;
                h.run_until("relay to queue the second write", PROMPT_STEPS, |h| {
                    h.sockets.get::<tcp::Socket>(handle).send_queue() == 11
                })
                .await;
                assert_eq!(h.guest().recv_queue(), 5);
                h.step_millis = STEP_MILLIS;
            }

            h.run_until("guest to receive the second write", PROMPT_STEPS, |h| {
                h.guest().recv_queue() == 11
            })
            .await;
        }
    }

    /// Regression for #1705: close-delimited HTTP must deliver EOF.
    #[tokio::test]
    async fn guest_close_delivers_eof_to_host_client() {
        let mut h = Harness::new();
        let client = h.connect_host().await;
        h.wait_for_guest_accept().await;

        let response = b"HTTP/1.0 200 OK\r\n\r\nhi";
        h.guest().send_slice(response).unwrap();
        h.guest().close();

        let reader = spawn_read_to_end(client);
        h.run_until("host client to see EOF", PROMPT_STEPS, |_| {
            reader.is_finished()
        })
        .await;
        assert_eq!(reader.await.unwrap(), response);

        h.assert_relays_cleaned_up().await;
    }

    #[tokio::test]
    async fn guest_close_keeps_host_to_guest_direction_open() {
        let mut h = Harness::new();
        let mut client = h.connect_host().await;
        h.wait_for_guest_accept().await;

        h.guest().send_slice(b"bye").unwrap();
        h.guest().close();

        let mut body = Vec::new();
        let mut eof = false;
        h.run_until(
            "host client to see guest data and EOF",
            PROMPT_STEPS,
            |_| {
                let mut chunk = [0u8; 64];
                loop {
                    match client.try_read(&mut chunk) {
                        Ok(0) => {
                            eof = true;
                            break;
                        }
                        Ok(n) => body.extend_from_slice(&chunk[..n]),
                        Err(_) => break,
                    }
                }
                eof
            },
        )
        .await;
        assert_eq!(body, b"bye");

        // The host can still send after the guest's FIN.
        client.write_all(b"late request").await.unwrap();
        client.shutdown().await.unwrap();
        assert_eq!(h.guest_recv_to_eof().await, b"late request");

        drop(client);
        h.assert_relays_cleaned_up().await;
    }

    #[tokio::test]
    async fn host_half_close_keeps_guest_to_host_direction_open() {
        let mut h = Harness::new();
        let mut client = h.connect_host().await;
        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();

        h.wait_for_guest_accept().await;
        assert_eq!(h.guest_recv_to_eof().await, b"request");
        assert_eq!(h.guest().state(), tcp::State::CloseWait);

        let reader = spawn_read_to_end(client);
        h.guest().send_slice(b"response").unwrap();
        h.guest().close();
        h.run_until("host client to see EOF", PROMPT_STEPS, |_| {
            reader.is_finished()
        })
        .await;
        assert_eq!(reader.await.unwrap(), b"response");

        h.assert_relays_cleaned_up().await;
    }

    #[tokio::test]
    async fn host_close_before_guest_accept_still_reaches_guest() {
        let mut h = Harness::new();
        let mut client = h.connect_host().await;
        // The relay task sees host EOF while the guest handshake is pending.
        client.shutdown().await.unwrap();

        h.wait_for_guest_accept().await;
        assert!(h.guest_recv_to_eof().await.is_empty());

        let reader = spawn_read_to_end(client);
        h.guest().send_slice(b"response").unwrap();
        h.guest().close();
        h.run_until("host client to see EOF", PROMPT_STEPS, |_| {
            reader.is_finished()
        })
        .await;
        assert_eq!(reader.await.unwrap(), b"response");

        h.assert_relays_cleaned_up().await;
    }

    #[tokio::test]
    async fn simultaneous_close_relays_both_directions() {
        let mut h = Harness::new();
        let mut client = h.connect_host().await;
        h.wait_for_guest_accept().await;

        // Both sides send and close before either has seen the other's FIN.
        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();
        h.guest().send_slice(b"response").unwrap();
        h.guest().close();

        let reader = spawn_read_to_end(client);
        assert_eq!(h.guest_recv_to_eof().await, b"request");
        h.run_until("host client to see EOF", PROMPT_STEPS, |_| {
            reader.is_finished()
        })
        .await;
        assert_eq!(reader.await.unwrap(), b"response");

        h.assert_relays_cleaned_up().await;
    }

    #[tokio::test]
    async fn guest_reset_ends_relay_while_host_idle() {
        let mut h = Harness::new();
        let client = h.connect_host().await;
        h.wait_for_guest_accept().await;

        h.guest().abort();
        h.assert_relays_cleaned_up().await;
        drop(client);
    }

    #[tokio::test]
    async fn queue_inbound_connection_wakes_poll_loop() {
        let mut h = Harness::new();
        h.shared.proxy_wake.drain();

        let _client = h.connect_host().await;

        assert!(h.publisher.inbound_rx.try_recv().is_ok());
        assert!(h.shared.proxy_wake.wait_timeout(Duration::ZERO));
    }

    /// The listener hands `listen()` the configured depth, and the queue holds that many.
    ///
    /// The kernel clamps the request to `net.core.somaxconn`, so the expectation is
    /// `min(requested, somaxconn)` read from the host rather than a fixed number: on a host left
    /// at 128, a 128-deep queue is the correct result. `TCP_INFO` on a listening socket reports
    /// that effective depth in `tcpi_sacked`, which pins the value given to `listen()` exactly,
    /// including that `TcpAcceptQueueSize::MAX` does not wrap negative on its way to the C `int`.
    /// Filling the queue without accepting then shows the kernel honours it.
    ///
    /// Linux only: `tcpi_sacked` has this meaning only there, and macOS clamps to
    /// `kern.ipc.somaxconn` with no equivalent way to read the result back.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn published_listener_queues_the_configured_backlog() {
        let somaxconn: u32 = std::fs::read_to_string("/proc/sys/net/core/somaxconn")
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

        for requested in [
            1,
            300,
            TcpAcceptQueueSize::DEFAULT.get(),
            TcpAcceptQueueSize::MAX,
        ] {
            let backlog = TcpAcceptQueueSize::try_from(requested).unwrap();
            let listener = bind_listener(loopback, backlog).unwrap();
            assert_eq!(
                effective_backlog(&listener),
                requested.min(somaxconn),
                "requested {requested} with somaxconn {somaxconn}",
            );
        }

        let listener = bind_listener(loopback, TcpAcceptQueueSize::try_from(300).unwrap()).unwrap();
        let addr = listener.local_addr().unwrap();
        let depth = effective_backlog(&listener) as usize;

        // Deliberately never accept: what is under test is the queue, not the accept loop.
        let mut held = Vec::with_capacity(depth);
        for _ in 0..depth {
            match tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => held.push(stream),
                Ok(Err(e)) => panic!("refused after {} of {depth} connections: {e}", held.len()),
                Err(_) => panic!("timed out after {} of {depth} connections", held.len()),
            }
        }
    }

    /// Accept-queue depth the kernel actually applied to a listening socket.
    #[cfg(target_os = "linux")]
    fn effective_backlog(listener: &TcpListener) -> u32 {
        use std::os::fd::AsRawFd;

        // SAFETY: `tcp_info` is plain old data, so the all-zero pattern is a valid value.
        let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
        // SAFETY: the descriptor is open for the listener's lifetime, and `info`/`len` describe a
        // writable buffer of exactly the size passed.
        let rc = unsafe {
            libc::getsockopt(
                listener.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_INFO,
                (&mut info as *mut libc::tcp_info).cast(),
                &mut len,
            )
        };
        assert_eq!(rc, 0, "TCP_INFO: {}", std::io::Error::last_os_error());
        // For a socket in LISTEN, Linux reports `sk_max_ack_backlog` here.
        info.tcpi_sacked
    }

    #[tokio::test]
    async fn inbound_relay_wakes_when_to_host_channel_slot_is_freed() {
        let shared = Arc::new(SharedState::new(4));
        shared.proxy_wake.drain();

        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::spawn(TcpStream::connect(addr));
        let (server_stream, _) = listener.accept().await.unwrap();
        let client = client.await.unwrap().unwrap();

        socket2::SockRef::from(&server_stream)
            .set_send_buffer_size(4096)
            .unwrap();

        let (to_host_tx, to_host_rx) = mpsc::channel(1);
        let (from_host_tx, _from_host_rx) = mpsc::channel(1);
        let task = tokio::spawn(inbound_relay_task(
            server_stream,
            to_host_rx,
            from_host_tx,
            shared.clone(),
        ));

        to_host_tx
            .send(Bytes::from(vec![b'a'; 64 * 1024 * 1024]))
            .await
            .unwrap();

        tokio::time::timeout(
            Duration::from_secs(1),
            to_host_tx.send(Bytes::from_static(b"next")),
        )
        .await
        .unwrap()
        .unwrap();

        assert!(shared.proxy_wake.wait_timeout(Duration::ZERO));

        drop(client);
        drop(to_host_tx);
        task.abort();
        let _ = task.await;
    }

    #[test]
    fn full_host_channel_returns_guest_data_for_retry() {
        let (to_host, mut to_host_rx) = mpsc::channel(1);

        let occupied = Bytes::from_static(b"occupied");
        to_host.try_send(occupied.clone()).unwrap();

        let pending = Bytes::from_static(b"preserve me");
        let unsent = try_send_to_host_relay(&to_host, pending.clone()).unwrap_err();
        assert_eq!(unsent, pending);

        assert_eq!(to_host_rx.try_recv().unwrap(), occupied);
        try_send_to_host_relay(&to_host, unsent).unwrap();
        assert_eq!(
            to_host_rx.try_recv().unwrap(),
            Bytes::from_static(b"preserve me")
        );
    }

    #[test]
    fn inject_udp_datagram_to_guest_counts_rx_bytes() {
        let shared = SharedState::new(4);
        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)), 50000);
        let guest = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 2)), 5353);

        inject_udp_datagram_to_guest(
            peer,
            guest,
            b"hello",
            &shared,
            EthernetAddress([0x02, 0, 0, 0, 0, 1]),
            EthernetAddress([0x02, 0, 0, 0, 0, 2]),
        );

        let frame = shared.rx_ring.pop().expect("published UDP frame");
        assert_eq!(shared.rx_bytes(), frame.len() as u64);
    }

    #[test]
    fn relay_udp_outbound_queues_reply_for_active_peer() {
        let (inbound_tx, inbound_rx) = inbound_channel(None, 1, 2);
        let (outbound_tx, mut outbound_rx) = mpsc::channel(1);
        let routes = Arc::new(Mutex::new(HashMap::new()));
        let peers = Arc::new(Mutex::new(PublishedUdpPeers::default()));
        let guest_ip = Ipv4Addr::new(172, 16, 0, 2);
        let host_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50000);
        let guest_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)), 49152);

        {
            let mut peers = peers.lock();
            peers.host_to_guest.insert(
                host_peer,
                PublishedUdpPeer {
                    names: Arc::from([]),
                    guest_addr: guest_peer,
                    last_seen: Instant::now(),
                },
            );
            peers.guest_to_host.insert(guest_peer, host_peer);
        }
        routes.lock().insert(
            5353,
            vec![PublishedUdpRoute {
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5353),
                outbound_tx,
                peers,
            }],
        );

        let publisher = PortPublisher {
            _listeners: PortPublisherHandle::default(),
            network_policy: NetworkPolicyHandle::new(NetworkPolicy::allow_all()),
            inbound_rx,
            pending_inbound: None,
            _inbound_tx: inbound_tx,
            connections: Vec::new(),
            guest_ip: Some(IpAddr::V4(guest_ip)),
            guest_ipv4: Some(guest_ip),
            guest_ipv6: None,
            ephemeral_port: Arc::new(AtomicU16::new(49152)),
            max_inbound: NonZeroUsize::new(256),
            time_wait: VecDeque::new(),

            tcp_ports: HashSet::new(),
            last_capacity_warning: None,
            udp_routes: routes,
        };
        let src = SocketAddr::new(IpAddr::V4(guest_ip), 5353);
        let frame = construct_udp_response(
            src,
            guest_peer,
            b"pong",
            EthernetAddress([0x02, 0, 0, 0, 0, 1]),
            EthernetAddress([0x02, 0, 0, 0, 0, 2]),
        )
        .unwrap();

        assert!(publisher.relay_udp_outbound(&frame, src, guest_peer));
        let outbound = outbound_rx.try_recv().unwrap();
        assert_eq!(outbound.peer, host_peer);
        assert_eq!(outbound.payload.as_ref(), b"pong");
    }

    #[test]
    fn relay_udp_outbound_ignores_inactive_peer() {
        let (inbound_tx, inbound_rx) = inbound_channel(None, 1, 2);
        let (outbound_tx, _outbound_rx) = mpsc::channel(1);
        let routes = Arc::new(Mutex::new(HashMap::new()));
        let guest_ip = Ipv4Addr::new(172, 16, 0, 2);
        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50000);

        routes.lock().insert(
            5353,
            vec![PublishedUdpRoute {
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5353),
                outbound_tx,
                peers: Arc::new(Mutex::new(PublishedUdpPeers::default())),
            }],
        );

        let publisher = PortPublisher {
            _listeners: PortPublisherHandle::default(),
            network_policy: NetworkPolicyHandle::new(NetworkPolicy::allow_all()),
            inbound_rx,
            pending_inbound: None,
            _inbound_tx: inbound_tx,
            connections: Vec::new(),
            guest_ip: Some(IpAddr::V4(guest_ip)),
            guest_ipv4: Some(guest_ip),
            guest_ipv6: None,
            ephemeral_port: Arc::new(AtomicU16::new(49152)),
            max_inbound: NonZeroUsize::new(256),
            time_wait: VecDeque::new(),

            tcp_ports: HashSet::new(),
            last_capacity_warning: None,
            udp_routes: routes,
        };
        let src = SocketAddr::new(IpAddr::V4(guest_ip), 5353);
        let frame = construct_udp_response(
            src,
            peer,
            b"pong",
            EthernetAddress([0x02, 0, 0, 0, 0, 1]),
            EthernetAddress([0x02, 0, 0, 0, 0, 2]),
        )
        .unwrap();

        assert!(!publisher.relay_udp_outbound(&frame, src, peer));
    }

    #[test]
    fn resolve_udp_guest_peer_returns_none_when_ephemeral_ports_exhausted() {
        let peers = Arc::new(Mutex::new(PublishedUdpPeers::default()));
        let gateway_ip = IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1));
        let now = Instant::now();

        {
            let mut peers = peers.lock();
            for port in UDP_EPHEMERAL_PORT_START..=u16::MAX {
                let host_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
                let guest_addr = SocketAddr::new(gateway_ip, port);
                peers.host_to_guest.insert(
                    host_peer,
                    PublishedUdpPeer {
                        names: Arc::from([]),
                        guest_addr,
                        last_seen: now,
                    },
                );
                peers.guest_to_host.insert(guest_addr, host_peer);
            }
        }

        let next = resolve_udp_guest_peer(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40000),
            gateway_ip,
            &mut peers.lock(),
            &AtomicU16::new(UDP_EPHEMERAL_PORT_START),
            || Arc::from([]),
        );

        assert!(next.is_none());
    }

    /// An ingress rule added after the listener is already serving applies to
    /// the next peer that connects: the policy is loaded per accept.
    #[tokio::test]
    async fn published_tcp_ingress_follows_a_live_policy_swap() {
        let policy = NetworkPolicyHandle::new(NetworkPolicy::allow_all());
        let listener =
            bind_listener((Ipv4Addr::LOCALHOST, 0).into(), TcpAcceptQueueSize::DEFAULT).unwrap();
        let address = listener.local_addr().unwrap();
        let (tx, mut inbound) = inbound_channel(None, 4, MAX_PENDING_INBOUND_CONNECTIONS);
        let (_stop, stopped) = oneshot::channel();
        let task = tokio::spawn(tcp_listener_task(
            Arc::new(listener),
            TEST_GUEST_PORT,
            Arc::new(Mutex::new(ConnectionLimit::Unlimited)),
            tx,
            policy.clone(),
            Arc::new(SharedState::new(4)),
            stopped,
        ));

        let allowed = TcpStream::connect(address).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), inbound.recv())
            .await
            .expect("allowed peer should be queued for the guest")
            .expect("publisher channel should stay open");
        drop(allowed);

        policy.replace(NetworkPolicy::none());

        let mut denied = TcpStream::connect(address).await.unwrap();
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(5), denied.read(&mut byte))
            .await
            .expect("denied peer should be reset promptly");
        assert!(
            !matches!(read, Ok(1)),
            "denied peer must not be relayed to the guest, got {read:?}",
        );
        assert!(
            inbound.try_recv().is_err(),
            "denied peer must not be queued for the guest",
        );
        task.abort();
    }

    /// Published UDP has no accept to gate, so each inbound datagram is
    /// evaluated against the policy current when it arrives.
    #[tokio::test]
    async fn published_udp_ingress_follows_a_live_policy_swap() {
        let policy = NetworkPolicyHandle::new(NetworkPolicy::allow_all());
        let shared = Arc::new(SharedState::new(8));
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let published = socket.local_addr().unwrap();
        let (tx, rx) = mpsc::channel(4);
        let task = tokio::spawn(udp_listener_task(
            Arc::new(socket),
            IpAddr::V4(TEST_GUEST_IPV4),
            IpAddr::V4(TEST_GATEWAY_IPV4),
            TEST_GUEST_PORT,
            rx,
            Arc::new(Mutex::new(PublishedUdpPeers::default())),
            Arc::new(AtomicU16::new(UDP_EPHEMERAL_PORT_START)),
            policy.clone(),
            shared.clone(),
            EthernetAddress([2, 0, 0, 0, 0, 1]),
            EthernetAddress([2, 0, 0, 0, 0, 2]),
        ));
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();

        // The listener owns a bound socket before the first datagram is sent.
        client.send_to(b"allowed", published).await.unwrap();
        let mut injected = false;
        for _ in 0..200 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            if shared.rx_ring.pop().is_some() {
                injected = true;
                break;
            }
        }
        assert!(injected, "allowed datagram should reach the guest");

        tx.send(PublishedUdpOutbound {
            peer: client.local_addr().unwrap(),
            payload: Bytes::from_static(b"allowed reply"),
        })
        .await
        .unwrap();
        let mut reply = [0; 32];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply[..n], b"allowed reply");

        policy.replace(NetworkPolicy::none());
        tx.send(PublishedUdpOutbound {
            peer: client.local_addr().unwrap(),
            payload: Bytes::from_static(b"late denied reply"),
        })
        .await
        .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), client.recv_from(&mut reply))
                .await
                .is_err(),
            "a denied peer received a late guest reply"
        );

        client.send_to(b"denied", published).await.unwrap();
        for _ in 0..200 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            assert!(
                shared.rx_ring.pop().is_none(),
                "denied datagram must not reach the guest"
            );
        }
        task.abort();
    }

    #[test]
    fn bind_exposure_keeps_loopback_distinct_from_lan_binds() {
        assert_eq!(
            bind_exposure(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            BindExposure::Loopback
        );
        assert_eq!(
            bind_exposure(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            BindExposure::Loopback
        );
        assert_eq!(
            bind_exposure(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            BindExposure::Wildcard
        );
        assert_eq!(
            bind_exposure(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
            BindExposure::Wildcard
        );
        assert_eq!(
            bind_exposure(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))),
            BindExposure::Interface
        );
    }
    fn listener_context() -> (ListenerContext, InboundReceiver) {
        let (inbound, receiver) = inbound_channel(None, 1, 2);
        let context = ListenerContext {
            backlog: TcpAcceptQueueSize::DEFAULT,
            inbound_limit: Arc::new(Mutex::new(ConnectionLimit::Unlimited)),
            inbound,
            routes: Arc::new(Mutex::new(HashMap::new())),
            guest_ipv4: Some(TEST_GUEST_IPV4),
            guest_ipv6: None,
            gateway_ipv4: Some(TEST_GATEWAY_IPV4),
            gateway_ipv6: None,
            ephemeral: Arc::new(AtomicU16::new(UDP_EPHEMERAL_PORT_START)),
            gateway_mac: [2, 0, 0, 0, 0, 1],
            guest_mac: [2, 0, 0, 0, 0, 2],
            policy: NetworkPolicyHandle::new(NetworkPolicy::allow_all()),
            shared: Arc::new(SharedState::new(4)),
            runtime: tokio::runtime::Handle::current(),
        };
        (context, receiver)
    }

    #[tokio::test]
    async fn live_ports_require_a_guest_address() {
        let handle = PortPublisherHandle::default();
        assert!(handle.replace(&[]).is_err());

        let (mut context, _inbound) = listener_context();
        context.guest_ipv4 = None;
        context.gateway_ipv4 = None;
        handle.initialize(&[], context);
        let port = PublishedPort {
            host_bind: Ipv4Addr::LOCALHOST.into(),
            host_port: 0,
            guest_port: TEST_GUEST_PORT,
            protocol: crate::config::PortProtocol::Tcp,
        };
        assert!(handle.replace(std::slice::from_ref(&port)).is_err());
        assert!(
            !handle.is_ready(),
            "no guest address means ports require restart"
        );

        let (context, _inbound) = listener_context();
        handle.initialize(&[], context);
        assert!(handle.is_ready());
        handle.replace(&[port]).unwrap();
    }

    #[tokio::test]
    async fn live_ports_retain_distinct_dynamic_udp_bindings() {
        let (context, _inbound) = listener_context();
        let routes = context.routes.clone();
        let handle = PortPublisherHandle::default();
        let port = PublishedPort {
            host_bind: Ipv4Addr::LOCALHOST.into(),
            host_port: 0,
            guest_port: TEST_GUEST_PORT,
            protocol: crate::config::PortProtocol::Udp,
        };
        handle.initialize(&[port.clone(), port.clone()], context);
        let before: Vec<_> = routes.lock()[&TEST_GUEST_PORT]
            .iter()
            .map(|route| route.bind_addr)
            .collect();
        assert_eq!(before.len(), 2);
        assert_ne!(before[0], before[1]);

        let control = handle.clone();
        let first = port.clone();
        tokio::task::spawn_blocking(move || control.replace(&[first.clone(), first]))
            .await
            .unwrap()
            .unwrap();
        let after: Vec<_> = routes.lock()[&TEST_GUEST_PORT]
            .iter()
            .map(|route| route.bind_addr)
            .collect();
        assert_eq!(
            before, after,
            "unchanged mappings must keep both host sockets"
        );

        let control = handle.clone();
        tokio::task::spawn_blocking(move || control.replace(&[port]))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(routes.lock()[&TEST_GUEST_PORT].len(), 1);
        assert!(std::net::UdpSocket::bind(before[0]).is_err());
        assert!(std::net::UdpSocket::bind(before[1]).is_ok());
    }

    #[tokio::test]
    async fn live_ports_failed_batch_preserves_the_old_listener() {
        let reserved = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = reserved.local_addr().unwrap();
        let occupied = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let occupied_address = occupied.local_addr().unwrap();
        let port = PublishedPort {
            host_bind: address.ip(),
            host_port: address.port(),
            guest_port: TEST_GUEST_PORT,
            protocol: crate::config::PortProtocol::Tcp,
        };
        let (context, mut inbound) = listener_context();
        let handle = PortPublisherHandle::default();
        drop(reserved);
        // Startup keeps serving successful binds even if another endpoint is occupied.
        handle.initialize(
            &[
                port.clone(),
                PublishedPort {
                    host_port: occupied_address.port(),
                    ..port.clone()
                },
            ],
            context,
        );

        let control = handle.clone();
        let next = PublishedPort {
            guest_port: TEST_GUEST_PORT + 1,
            ..port.clone()
        };
        let error = tokio::task::spawn_blocking(move || {
            control.replace(&[
                PublishedPort {
                    guest_port: TEST_GUEST_PORT + 1,
                    ..port.clone()
                },
                PublishedPort {
                    host_port: occupied_address.port(),
                    ..port
                },
            ])
        })
        .await
        .unwrap()
        .unwrap_err();
        let _client = TcpStream::connect(address).await.unwrap();
        let accepted = tokio::time::timeout(Duration::from_secs(5), inbound.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(accepted.guest_port, TEST_GUEST_PORT);
        assert_eq!(error.kind(), ErrorKind::AddrInUse);
        assert!(
            error.to_string().contains(&occupied_address.to_string()),
            "{error}"
        );
        assert!(error.to_string().contains("tcp"), "{error}");

        // Removing the failed startup mapping recovers without restarting.
        let control = handle.clone();
        tokio::task::spawn_blocking(move || control.replace(&[next]))
            .await
            .unwrap()
            .unwrap();
        let _client = TcpStream::connect(address).await.unwrap();
        let accepted = tokio::time::timeout(Duration::from_secs(5), inbound.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(accepted.guest_port, TEST_GUEST_PORT + 1);
    }

    #[tokio::test]
    async fn live_ports_retarget_and_remove_preserve_queued_tcp_streams() {
        let reserved = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = reserved.local_addr().unwrap();
        let port = PublishedPort {
            host_bind: address.ip(),
            host_port: address.port(),
            guest_port: TEST_GUEST_PORT,
            protocol: crate::config::PortProtocol::Tcp,
        };
        let (context, mut inbound) = listener_context();
        let handle = PortPublisherHandle::default();
        drop(reserved);
        handle.initialize(std::slice::from_ref(&port), context);
        let mut client = TcpStream::connect(address).await.unwrap();
        // Leave the accepted connection queued while the listener is retargeted.
        tokio::time::timeout(Duration::from_secs(5), async {
            while inbound.is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        let control = handle.clone();
        tokio::time::timeout(
            Duration::from_secs(5),
            tokio::task::spawn_blocking(move || {
                control.replace(&[PublishedPort {
                    guest_port: TEST_GUEST_PORT + 1,
                    ..port
                }])
            }),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        let mut original = inbound.recv().await.unwrap();
        assert_eq!(original.guest_port, TEST_GUEST_PORT);
        let _new_client = TcpStream::connect(address).await.unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), inbound.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(next.guest_port, TEST_GUEST_PORT + 1);

        // Remove the listener with a full one-slot queue and more peers waiting.
        // The consumer keeps draining while the control worker joins the listener.
        let mut peers = Vec::new();
        for _ in 0..16 {
            peers.push(TcpStream::connect(address).await.unwrap());
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while inbound.is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let control = handle.clone();
        let mut removal = tokio::task::spawn_blocking(move || control.replace(&[]));
        let queued = tokio::time::timeout(Duration::from_secs(5), async {
            let mut queued = Vec::new();
            loop {
                tokio::select! {
                    Some(connection) = inbound.recv() => queued.push(connection),
                    result = &mut removal => {
                        result.unwrap().unwrap();
                        break;
                    }
                }
            }
            while let Ok(connection) = inbound.try_recv() {
                queued.push(connection);
            }
            queued
        })
        .await
        .unwrap();
        assert!(!queued.is_empty());
        for mut connection in queued {
            assert_eq!(connection.guest_port, TEST_GUEST_PORT + 1);
            let peer_address = connection.stream.peer_addr().unwrap();
            let peer = peers
                .iter_mut()
                .find(|peer| peer.local_addr().unwrap() == peer_address)
                .unwrap();
            peer.write_all(b"kept").await.unwrap();
            let mut data = [0; 4];
            tokio::time::timeout(
                Duration::from_secs(5),
                connection.stream.read_exact(&mut data),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(&data, b"kept");
        }
        assert!(TcpStream::connect(address).await.is_err());
        client.write_all(b"still connected").await.unwrap();
        let mut data = [0; 15];
        tokio::time::timeout(
            Duration::from_secs(5),
            original.stream.read_exact(&mut data),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&data, b"still connected");
    }
}
