//! Replace host listeners without touching accepted TCP relays.

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::AtomicU16;

use parking_lot::{Mutex, MutexGuard};
use smoltcp::wire::EthernetAddress;
use tokio::net::{TcpListener, UdpSocket};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use super::publisher::{
    BoundPortSocket, BoundPublishedPort, BoundPublishedPorts, CHANNEL_CAPACITY, InboundSender,
    PublishedUdpPeers, PublishedUdpRoute, bind_listener, tcp_listener_task, udp_ips_for_bind,
    udp_listener_task,
};
use crate::config::{ConnectionLimit, PortProtocol, PublishedPort, TcpAcceptQueueSize};
use crate::netstack::shared::SharedState;
use crate::policy::NetworkPolicyHandle;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Host listener control shared with the runtime executor.
#[derive(Clone)]
pub struct PortPublisherHandle {
    inner: Arc<Mutex<Option<Listeners>>>,
    inbound_limit: Arc<Mutex<ConnectionLimit>>,
    host_managed: bool,
}

pub(super) struct ListenerContext {
    pub backlog: TcpAcceptQueueSize,
    pub inbound_limit: Arc<Mutex<ConnectionLimit>>,
    pub inbound: InboundSender,
    pub routes: Arc<Mutex<HashMap<u16, Vec<PublishedUdpRoute>>>>,
    pub guest_ipv4: Option<Ipv4Addr>,
    pub guest_ipv6: Option<Ipv6Addr>,
    pub gateway_ipv4: Option<Ipv4Addr>,
    pub gateway_ipv6: Option<Ipv6Addr>,
    pub ephemeral: Arc<AtomicU16>,
    pub gateway_mac: [u8; 6],
    pub guest_mac: [u8; 6],
    pub policy: NetworkPolicyHandle,
    pub shared: Arc<SharedState>,
    pub runtime: Handle,
}

/// Bound replacement listeners ready to commit alongside policy and settings updates.
pub struct PreparedPortReplacement<'a> {
    guard: MutexGuard<'a, Option<Listeners>>,
    staged: Vec<(PublishedPort, BoundSocket, Option<usize>)>,
}

struct Listeners {
    context: ListenerContext,
    entries: Vec<Listener>,
}

#[derive(Clone)]
enum BoundSocket {
    Tcp(Arc<TcpListener>),
    Udp(Arc<UdpSocket>),
}

struct Listener {
    port: PublishedPort,
    socket: BoundSocket,
    task: JoinHandle<io::Result<()>>,
    stop: Option<oneshot::Sender<()>>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl PortPublisherHandle {
    pub(crate) fn for_profile(profile: microsandbox_types::DeploymentProfile) -> Self {
        Self {
            host_managed: profile == microsandbox_types::DeploymentProfile::MultiTenant,
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub(super) fn initialize(&self, ports: &[PublishedPort], mut context: ListenerContext) {
        let initial = *context.inbound_limit.lock();
        *self.inbound_limit.lock() = initial;
        context.inbound_limit = self.inbound_limit.clone();
        let mut listeners = Listeners {
            context,
            entries: Vec::new(),
        };
        for port in ports {
            match listeners.context.bind(port, listeners.context.backlog) {
                Ok(socket) => {
                    let listener = listeners.context.spawn(port.clone(), socket);
                    listeners.entries.push(listener);
                }
                Err(error) => tracing::error!(?port, %error, "published port listener failed"),
            }
        }
        *self.inner.lock() = Some(listeners);
    }

    pub(super) fn initialize_bound(
        &self,
        published_ports: BoundPublishedPorts,
        mut context: ListenerContext,
    ) {
        let initial = *context.inbound_limit.lock();
        *self.inbound_limit.lock() = initial;
        context.inbound_limit = self.inbound_limit.clone();
        let mut listeners = Listeners {
            context,
            entries: Vec::new(),
        };
        for bound in published_ports.ports {
            let BoundPublishedPort { port, socket, .. } = bound;
            let socket = match socket {
                BoundPortSocket::Tcp(listener) => BoundSocket::Tcp(Arc::new(listener)),
                BoundPortSocket::Udp { socket, .. } => BoundSocket::Udp(Arc::new(socket)),
            };
            let listener = listeners.context.spawn(port, socket);
            listeners.entries.push(listener);
        }
        *self.inner.lock() = Some(listeners);
    }

    /// Update the inbound TCP limit observed by listener tasks when setting queue deadlines.
    ///
    /// Uses a lock independent from listener replacement so the packet loop can apply
    /// settings updates without deadlocking behind a retiring listener waiting to hand off.
    pub(crate) fn set_inbound_limit(&self, limit: ConnectionLimit) {
        *self.inbound_limit.lock() = limit;
    }

    /// Whether listener control is installed and the guest has a usable address.
    pub fn is_ready(&self) -> bool {
        !self.host_managed
            && self.inner.lock().as_ref().is_some_and(|listeners| {
                listeners.context.guest_ipv4.is_some() || listeners.context.guest_ipv6.is_some()
            })
    }

    /// Replace listeners from a blocking control worker. Accepted TCP flows are untouched.
    ///
    /// Bind every new endpoint before stopping any listener. An endpoint whose bind
    /// overlaps a retiring listener must be changed using a restart instead.
    pub fn replace(&self, ports: &[PublishedPort]) -> io::Result<()> {
        self.prepare(ports)?.apply_with(|| {});
        Ok(())
    }

    /// Validate and bind all replacement endpoints without altering running listeners.
    ///
    /// Commit the returned handle with [`PreparedPortReplacement::apply_with`] so retiring
    /// listeners stop under the old policy, policy/settings update, and new listeners only
    /// start once the new policy is active.
    pub fn prepare(&self, ports: &[PublishedPort]) -> io::Result<PreparedPortReplacement<'_>> {
        if self.host_managed {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "published ports are host-managed in multi-tenant sandboxes",
            ));
        }
        let mut guard = self.inner.lock();
        let listeners = guard
            .as_mut()
            .ok_or_else(|| io::Error::other("port publisher is not ready"))?;
        let mut staged = Vec::new();
        let mut reused = vec![false; listeners.entries.len()];
        for (index, port) in ports.iter().enumerate() {
            if port.guest_port == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "guest port must be nonzero",
                ));
            }
            if port.host_port != 0
                && ports[..index]
                    .iter()
                    .any(|other| same_endpoint(port, other))
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "duplicate published endpoint",
                ));
            }
            listeners.context.validate_family(port)?;
            let existing = listeners
                .entries
                .iter()
                .enumerate()
                .find(|(index, entry)| !reused[*index] && same_endpoint(&entry.port, port));
            let (socket, existing_index) = match existing {
                Some((index, entry)) => {
                    // Each dynamic mapping owns its own OS-assigned socket, even
                    // when several mappings have the same guest destination.
                    reused[index] = true;
                    (entry.socket.clone(), Some(index))
                }
                None => (
                    listeners.context.bind(port, listeners.context.backlog)?,
                    None,
                ),
            };
            staged.push((port.clone(), socket, existing_index));
        }

        Ok(PreparedPortReplacement { guard, staged })
    }
}

impl PreparedPortReplacement<'_> {
    /// Commit the staged listener replacement around an infallible policy/settings publish.
    ///
    /// Retiring and retargeted listeners stop while the previous policy is still active,
    /// `publish_policy` then installs the new settings and policy, and finally newly added
    /// or retargeted listeners begin accepting traffic under that new policy.
    pub fn apply_with(mut self, publish_policy: impl FnOnce()) {
        // Nothing fallible follows this point. Retain sockets during task replacement
        // so retargeting the guest port never releases the host bind.
        let listeners = self
            .guard
            .as_mut()
            .expect("prepared port replacement holds initialized listeners");
        let runtime = listeners.context.runtime.clone();
        let mut retained = Vec::new();
        let mut retained_indices = Vec::new();
        for (index, entry) in listeners.entries.drain(..).enumerate() {
            if self.staged.iter().any(|(port, _, existing_index)| {
                *existing_index == Some(index) && port.guest_port == entry.port.guest_port
            }) {
                retained_indices.push(index);
                retained.push(entry);
                continue;
            }
            if let Some(stop) = entry.stop {
                // Stop accepting, but finish handing any already-accepted TCP stream
                // to the poll loop even when its bounded queue is full.
                let _ = stop.send(());
            } else {
                entry.task.abort();
            }
            let _ = runtime.block_on(entry.task);
            if let BoundSocket::Udp(socket) = &entry.socket {
                let bind = socket
                    .local_addr()
                    .expect("bound UDP socket has an address");
                let mut routes = listeners.context.routes.lock();
                if let Some(routes) = routes.get_mut(&entry.port.guest_port) {
                    routes.retain(|route| route.bind_addr != bind);
                }
            }
        }

        publish_policy();

        for (port, socket, existing_index) in self.staged {
            if !existing_index.is_some_and(|index| retained_indices.contains(&index)) {
                retained.push(listeners.context.spawn(port, socket));
            }
        }

        listeners.entries = retained;
    }
}

impl ListenerContext {
    fn validate_family(&self, port: &PublishedPort) -> io::Result<()> {
        if self.guest_ipv4.is_none() && self.guest_ipv6.is_none()
            || port.protocol == PortProtocol::Udp
                && udp_ips_for_bind(
                    port.host_bind,
                    self.guest_ipv4,
                    self.guest_ipv6,
                    self.gateway_ipv4,
                    self.gateway_ipv6,
                )
                .is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "published port has no usable guest address family",
            ));
        }
        Ok(())
    }

    fn bind(&self, port: &PublishedPort, backlog: TcpAcceptQueueSize) -> io::Result<BoundSocket> {
        self.validate_family(port)?;
        let _entered = self.runtime.enter();
        let bind = SocketAddr::new(port.host_bind, port.host_port);
        let socket = match port.protocol {
            PortProtocol::Tcp => {
                bind_listener(bind, backlog).map(|s| BoundSocket::Tcp(Arc::new(s)))
            }
            PortProtocol::Udp => std::net::UdpSocket::bind(bind).and_then(|socket| {
                socket.set_nonblocking(true)?;
                UdpSocket::from_std(socket).map(|s| BoundSocket::Udp(Arc::new(s)))
            }),
        };

        socket.map_err(|error| {
            let protocol = match port.protocol {
                PortProtocol::Tcp => "tcp",
                PortProtocol::Udp => "udp",
            };
            io::Error::new(
                error.kind(),
                format!("cannot bind published port {bind}/{protocol}: {error}"),
            )
        })
    }

    fn spawn(&self, port: PublishedPort, socket: BoundSocket) -> Listener {
        let (stop_tx, stop_rx) = oneshot::channel();
        let stop = matches!(&socket, BoundSocket::Tcp(_)).then_some(stop_tx);
        let task =
            match &socket {
                BoundSocket::Tcp(listener) => self.runtime.spawn(tcp_listener_task(
                    listener.clone(),
                    port.guest_port,
                    self.inbound_limit.clone(),
                    self.inbound.clone(),
                    self.policy.clone(),
                    self.shared.clone(),
                    stop_rx,
                )),
                BoundSocket::Udp(socket) => {
                    let (guest, gateway) = udp_ips_for_bind(
                        port.host_bind,
                        self.guest_ipv4,
                        self.guest_ipv6,
                        self.gateway_ipv4,
                        self.gateway_ipv6,
                    )
                    .expect("address family checked before binding");
                    let (outbound_tx, outbound_rx) = mpsc::channel(CHANNEL_CAPACITY);
                    let peers = Arc::new(Mutex::new(PublishedUdpPeers::default()));
                    self.routes.lock().entry(port.guest_port).or_default().push(
                        PublishedUdpRoute {
                            bind_addr: socket
                                .local_addr()
                                .expect("bound UDP socket has an address"),
                            outbound_tx,
                            peers: peers.clone(),
                        },
                    );
                    self.runtime.spawn(udp_listener_task(
                        socket.clone(),
                        guest,
                        gateway,
                        port.guest_port,
                        outbound_rx,
                        peers,
                        self.ephemeral.clone(),
                        self.policy.clone(),
                        self.shared.clone(),
                        EthernetAddress(self.gateway_mac),
                        EthernetAddress(self.guest_mac),
                    ))
                }
            };
        Listener {
            port,
            socket,
            task,
            stop,
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Default for PortPublisherHandle {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(None)),
            inbound_limit: Arc::new(Mutex::new(ConnectionLimit::Unlimited)),
            host_managed: false,
        }
    }
}

impl Drop for Listeners {
    fn drop(&mut self) {
        for entry in &self.entries {
            entry.task.abort();
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn same_endpoint(a: &PublishedPort, b: &PublishedPort) -> bool {
    a.host_bind == b.host_bind
        && a.host_port == b.host_port
        && a.protocol == b.protocol
        && (a.host_port != 0 || a.guest_port == b.guest_port)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::IpAddr;
    use std::num::NonZeroUsize;
    use std::time::Duration;

    use tokio::io::AsyncReadExt as _;
    use tokio::net::TcpStream;

    use super::*;
    use crate::policy::NetworkPolicy;

    #[test]
    fn set_inbound_limit_does_not_block_on_listener_replacement_lock() {
        let handle = PortPublisherHandle::default();
        let _replace_lock = handle.inner.lock();
        let limit = ConnectionLimit::Limited(NonZeroUsize::new(4).unwrap());
        handle.set_inbound_limit(limit);
        assert_eq!(*handle.inbound_limit.lock(), limit);
    }

    #[test]
    fn new_listener_observes_policy_published_during_apply_with() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let (inbound_tx, mut inbound_rx) = super::super::publisher::inbound_channel_for_test();
        let shared = Arc::new(SharedState::new(64));
        let policy = NetworkPolicyHandle::new(NetworkPolicy::allow_all());
        let handle = PortPublisherHandle::default();
        handle.initialize(
            &[],
            ListenerContext {
                backlog: TcpAcceptQueueSize::default(),
                inbound_limit: Arc::new(Mutex::new(ConnectionLimit::Unlimited)),
                inbound: inbound_tx,
                routes: Arc::new(Mutex::new(HashMap::new())),
                guest_ipv4: Some(Ipv4Addr::new(10, 0, 2, 15)),
                guest_ipv6: None,
                gateway_ipv4: Some(Ipv4Addr::new(10, 0, 2, 2)),
                gateway_ipv6: None,
                ephemeral: Arc::new(AtomicU16::new(49152)),
                gateway_mac: [0x02, 0, 0, 0, 0, 1],
                guest_mac: [0x02, 0, 0, 0, 0, 2],
                policy: policy.clone(),
                shared,
                runtime: runtime.handle().clone(),
            },
        );

        let probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let host_port = probe.local_addr().unwrap().port();
        drop(probe);

        let prepared = handle
            .prepare(&[PublishedPort {
                host_port,
                guest_port: 8080,
                protocol: PortProtocol::Tcp,
                host_bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
            }])
            .unwrap();

        // A peer connects while the socket is bound and the old allow-all policy is still active.
        let mut peer = runtime
            .block_on(TcpStream::connect((Ipv4Addr::LOCALHOST, host_port)))
            .unwrap();
        assert!(inbound_rx.try_recv().is_err());

        // Publish the denying policy inside apply_with before the new listener begins accepting.
        prepared.apply_with(|| {
            policy.replace(NetworkPolicy::none());
        });

        // The racing peer must be rejected under the new deny-all policy, never handed to the guest.
        let mut buf = [0u8; 16];
        let read = runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(2), peer.read(&mut buf)).await
        });
        match read {
            Ok(Ok(0)) | Ok(Err(_)) => {}
            other => panic!("expected racing peer to be rejected by new policy, got {other:?}"),
        }
        assert!(inbound_rx.try_recv().is_err());
    }
}
