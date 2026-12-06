//! Connection tracker: manages smoltcp TCP sockets for the poll loop.
//!
//! Creates sockets on SYN detection, tracks connection lifecycle, relays data
//! between smoltcp sockets and proxy task channels, and cleans up closed
//! connections.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};

use bytes::Bytes;
use smoltcp::iface::{SocketHandle, SocketSet};
use smoltcp::socket::tcp;
use smoltcp::wire::IpListenEndpoint;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::AbortHandle;

use crate::netstack::shared::{SharedState, normalize_hostname};
use crate::policy::{HostnameSource, NetworkPolicy, NetworkPolicyHandle};
use crate::tcp::deferred_close::DeferredClose;
use crate::tcp::pending::PendingConnect;
use crate::tcp::socket::new_guest_socket;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Log target for opt-in profiling events.
const PROFILING_TARGET: &str = "microsandbox::profiling";

/// TCP socket receive buffer size (64 KiB).
const TCP_RX_BUF_SIZE: usize = 65536;

/// TCP socket transmit buffer size (64 KiB).
const TCP_TX_BUF_SIZE: usize = 65536;

/// Capacity of the mpsc channels between the poll loop and proxy tasks.
const CHANNEL_CAPACITY: usize = 32;

/// Buffer size for reading from smoltcp sockets.
const RELAY_BUF_SIZE: usize = 16384;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Terminal connection status reported by an outbound proxy task.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProxyConnectStatus {
    /// No final proxy connection status has been reported yet.
    Pending = 0,
    /// The proxy connected to the upstream.
    Connected = 1,
    /// The proxy denied the connection before dialing upstream.
    PolicyDenied = 2,
    /// The proxy attempted to dial upstream and the connect failed.
    UpstreamConnectFailed = 3,
}

/// Shared status for an outbound proxy task.
///
/// The smoltcp poll loop reads this when the proxy task exits to decide
/// whether the guest should see a clean close or a TCP reset.
pub struct ProxyConnectState {
    status: AtomicU8,
    hostname: OnceLock<String>,
    names: Vec<String>,
    tunnel_names: OnceLock<Vec<String>>,
    remote_authority: OnceLock<String>,
    dns_proxy: bool,
    policy: OnceLock<NetworkPolicyHandle>,
    platform_policy: OnceLock<Arc<NetworkPolicy>>,
    task: OnceLock<AbortHandle>,
    tunnel_destination: OnceLock<SocketAddr>,
}

/// Tracks TCP connections between guest and proxy tasks.
///
/// Each guest TCP connection maps to a smoltcp socket and a pair of channels
/// connecting it to a tokio proxy task. The tracker handles:
///
/// - **Socket creation** — on SYN detection, before smoltcp processes the frame.
/// - **Data relay** — shuttles bytes between smoltcp sockets and channels.
/// - **Lifecycle detection** — identifies newly-established connections for
///   proxy spawning.
/// - **Cleanup** — removes closed sockets from the socket set.
pub struct TcpConnectionTracker {
    /// Active connections keyed by smoltcp socket handle.
    connections: HashMap<SocketHandle, Connection>,
    /// Secondary index for O(1) duplicate-SYN detection by (src, dst) 4-tuple.
    connection_keys: HashSet<(SocketAddr, SocketAddr)>,
    /// Max concurrent connections (from NetworkConfig).
    max_tcp_connections: Option<NonZeroUsize>,
    tcp_nagle: bool,
    rejected_connections: u64,
}

/// Deprecated name for [`TcpConnectionTracker`].
#[deprecated(note = "use TcpConnectionTracker instead")]
pub type ConnectionTracker = TcpConnectionTracker;

/// How to handle a guest TCP handshake after evaluating policy.
pub enum TcpAcceptMode {
    /// Complete the handshake only after the host connection succeeds.
    WaitForUpstream,
    /// Delegate policy checks to the DNS forwarder for the lifetime of this connection.
    DnsProxy,
    /// Accept for hostname inspection.
    AcceptImmediately,
    /// Accept only to send an HTTP denial response.
    RespondWithDenial,
    /// Leave the destination without a socket so smoltcp sends a reset.
    Reject,
}

/// Ownership of an optional connect-before-accept host socket.
enum UpstreamConnection {
    /// The handshake does not require a host dial here; the proxy dials if needed.
    Deferred,
    /// The dial failed or its stream was handed off; no host socket is owned here.
    Finished,
    /// Wait for smoltcp to validate a guest SYN before starting the host dial.
    Waiting,
    /// Host dial is in progress while the guest's SYN-ACK remains paused.
    Connecting(PendingConnect),
    /// Host connection succeeded; resume the guest handshake, then pass this
    /// stream to the proxy for reuse.
    Connected(TcpStream),
}

/// Internal state for a single tracked TCP connection.
struct Connection {
    /// Guest source address (from the guest's SYN).
    src: SocketAddr,
    /// Original destination (from the guest's SYN).
    dst: SocketAddr,
    /// Sends data from smoltcp socket to proxy task (guest → server).
    ///
    /// Set to `None` once the guest half-closes (FIN) and all its data has
    /// been relayed: dropping the sender makes the proxy task's
    /// `from_smoltcp.recv()` return `None`, propagating the half-close
    /// upstream while the server → guest direction stays open.
    to_proxy: Option<mpsc::Sender<Bytes>>,
    /// Receives data from proxy task to write to smoltcp socket (server → guest).
    from_proxy: mpsc::Receiver<Bytes>,
    /// Proxy-side channel ends, held until the connection is ESTABLISHED.
    /// Taken by [`TcpConnectionTracker::take_new_connections()`].
    proxy_channels: Option<ProxyChannels>,
    /// Whether a proxy task has been spawned for this connection.
    proxy_spawned: bool,
    /// Host dial and socket held until the guest handshake completes.
    upstream: UpstreamConnection,
    /// Status reported by the proxy task before it exits.
    proxy_connect: Arc<ProxyConnectState>,
    /// Partial data from proxy that couldn't be fully written to smoltcp socket.
    write_buf: Option<(Bytes, usize)>,
    /// Data read from smoltcp socket that couldn't be sent to proxy (channel full).
    /// Must be sent before reading more from the socket to preserve stream order.
    read_buf: Option<Bytes>,
    /// Progress deadline while draining after the host task exits.
    deferred_close: DeferredClose,
    /// Egress policy already denied this flow at SYN time; the connection
    /// was accepted only so an HTTP/HTTPS client can be answered with 403.
    policy_denied: bool,
    /// Last policy checked for this connection; a new snapshot triggers revocation.
    network_policy: Arc<NetworkPolicy>,
    evaluated_hostname: bool,
    evaluated_tunnel: bool,
}

/// Proxy-side channel ends, created at socket creation time and taken when
/// the connection becomes ESTABLISHED.
struct ProxyChannels {
    /// Receive data from smoltcp socket (guest → proxy task).
    from_smoltcp: mpsc::Receiver<Bytes>,
    /// Send data to smoltcp socket (proxy task → guest).
    to_smoltcp: mpsc::Sender<Bytes>,
}

/// Information for spawning a proxy task for a newly established connection.
///
/// Returned by [`TcpConnectionTracker::take_new_connections()`]. The poll loop
/// passes this to the proxy task spawner.
pub struct NewConnection {
    /// Host socket opened before completing the guest handshake, if authorized.
    /// `None` for deferred hostname checks, local DNS handling, or denial responses.
    pub upstream: Option<TcpStream>,
    /// Original destination the guest was connecting to.
    pub dst: SocketAddr,
    /// Receive data from smoltcp socket (guest → proxy task).
    pub from_smoltcp: mpsc::Receiver<Bytes>,
    /// Send data to smoltcp socket (proxy task → guest).
    pub to_smoltcp: mpsc::Sender<Bytes>,
    /// Status the proxy task updates before it exits.
    pub proxy_connect: Arc<ProxyConnectState>,
    /// Egress policy already denied this flow at SYN time. The dispatcher
    /// must answer it (HTTP 403) and never dial upstream.
    pub policy_denied: bool,
    /// Latest policy checked before handing the connection to its proxy.
    pub network_policy: Arc<NetworkPolicy>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl ProxyConnectStatus {
    fn as_u8(self) -> u8 {
        self as u8
    }

    fn from_u8(value: u8) -> Self {
        match value {
            value if value == Self::Connected as u8 => Self::Connected,
            value if value == Self::PolicyDenied as u8 => Self::PolicyDenied,
            value if value == Self::UpstreamConnectFailed as u8 => Self::UpstreamConnectFailed,
            _ => Self::Pending,
        }
    }
}

impl ProxyConnectState {
    /// Create a new pending proxy connection status.
    pub fn new() -> Self {
        Self {
            status: AtomicU8::new(ProxyConnectStatus::Pending.as_u8()),
            hostname: OnceLock::new(),
            names: Vec::new(),
            tunnel_names: OnceLock::new(),
            remote_authority: OnceLock::new(),
            dns_proxy: false,
            policy: OnceLock::new(),
            platform_policy: OnceLock::new(),
            task: OnceLock::new(),
            tunnel_destination: OnceLock::new(),
        }
    }

    /// Retain the authenticated or inspected name for later policy revocation.
    pub fn record_hostname(&self, hostname: &str) {
        let _ = self.hostname.set(normalize_hostname(hostname));
    }

    /// Name observed on this connection, when available.
    pub fn hostname(&self) -> Option<&str> {
        self.hostname.get().map(String::as_str)
    }

    pub(crate) fn flow_names(&self, dst: SocketAddr) -> &[String] {
        if self.tunnel_destination.get() == Some(&dst) {
            return self.tunnel_names.get().map_or(&[], Vec::as_slice);
        }
        &self.names
    }

    pub(crate) fn policy_source<'a>(
        &'a self,
        dst: SocketAddr,
        sni: Option<&'a str>,
    ) -> HostnameSource<'a> {
        if self.tunnel_destination.get() == Some(&dst)
            && let Some(authority) = self.remote_authority.get()
        {
            return HostnameSource::ProxyAuthority(authority);
        }
        HostnameSource::Established {
            names: self.flow_names(dst),
            sni,
        }
    }

    /// Record a CONNECT target separately from the proxy endpoint.
    pub(crate) fn record_tunnel_destination(
        &self,
        destination: SocketAddr,
        authority: Option<&str>,
        shared: &SharedState,
    ) {
        if let Some(authority) = authority {
            let _ = self.remote_authority.set(authority.to_owned());
        }
        let _ = self
            .tunnel_names
            .set(shared.flow_hostnames(destination.ip()));
        let _ = self.tunnel_destination.set(destination);
    }

    /// Bind application-layer checks to the live policy before starting the proxy.
    pub(crate) fn follow_policy(
        &self,
        policy: NetworkPolicyHandle,
        platform: Option<Arc<NetworkPolicy>>,
    ) {
        if let Some(platform) = platform {
            let _ = self.platform_policy.set(platform);
        }
        let _ = self.policy.set(policy);
    }

    pub(crate) fn platform_policy(&self) -> Option<&NetworkPolicy> {
        self.platform_policy.get().map(Arc::as_ref)
    }

    /// Current policy for deferred checks; isolated proxies use their supplied policy.
    pub(crate) fn current_policy(&self, initial: &Arc<NetworkPolicy>) -> Arc<NetworkPolicy> {
        self.policy
            .get()
            .map_or_else(|| initial.clone(), NetworkPolicyHandle::load)
    }

    pub(crate) fn policy_handle(&self) -> Option<NetworkPolicyHandle> {
        self.policy.get().cloned()
    }

    /// Retain cancellation so revocation closes even a stalled upstream socket.
    pub(crate) fn track_task(&self, task: AbortHandle) {
        let _ = self.task.set(task);
    }

    /// Mark the proxy as successfully connected to upstream.
    pub fn mark_connected(&self) {
        self.store(ProxyConnectStatus::Connected);
    }

    /// Mark the proxy as denied by egress policy before dialing upstream.
    pub fn mark_policy_denied(&self) {
        self.store(ProxyConnectStatus::PolicyDenied);
    }

    /// Mark the proxy as failed while dialing upstream.
    pub fn mark_upstream_connect_failed(&self) {
        self.store(ProxyConnectStatus::UpstreamConnectFailed);
    }

    /// Load the latest proxy connection status.
    pub fn status(&self) -> ProxyConnectStatus {
        ProxyConnectStatus::from_u8(self.status.load(Ordering::Acquire))
    }

    fn store(&self, status: ProxyConnectStatus) {
        self.status.store(status.as_u8(), Ordering::Release);
    }
}

impl Default for ProxyConnectState {
    fn default() -> Self {
        Self::new()
    }
}

impl TcpConnectionTracker {
    /// Update the cap for new TCP connections. Existing connections drain normally.
    pub(crate) fn set_limit(&mut self, limit: Option<NonZeroUsize>) {
        self.max_tcp_connections = limit;
    }

    /// Create a new tracker with the given connection limit.
    pub fn new(max_tcp_connections: Option<NonZeroUsize>) -> Self {
        Self::with_tcp_nagle(max_tcp_connections, false)
    }

    pub(crate) fn with_tcp_nagle(
        max_tcp_connections: Option<NonZeroUsize>,
        tcp_nagle: bool,
    ) -> Self {
        Self {
            connections: HashMap::new(),
            connection_keys: HashSet::new(),
            max_tcp_connections,
            tcp_nagle,
            rejected_connections: 0,
        }
    }

    /// Cumulative connections refused because the active connection cap was full.
    pub(crate) fn rejected_connections(&self) -> u64 {
        self.rejected_connections
    }

    /// Returns `true` if a tracked socket already exists for this exact
    /// connection (same source AND destination). O(1) via HashSet lookup.
    pub fn has_socket_for(&self, src: &SocketAddr, dst: &SocketAddr) -> bool {
        self.connection_keys.contains(&(*src, *dst))
    }

    /// Attach a host dial to the socket `handle` returned by [`Self::poll_connects`].
    /// Removing that connection also cancels its pending dial.
    pub(crate) fn track_connect(&mut self, handle: SocketHandle, pending: PendingConnect) {
        if let Some(conn) = self.connections.get_mut(&handle) {
            conn.upstream = UpstreamConnection::Connecting(pending);
        }
    }

    /// Finish host dials and collect sockets whose validated SYN needs a dial.
    /// Returns `(socket handle, guest destination)` pairs to dial and track.
    pub(crate) fn poll_connects(
        &mut self,
        sockets: &mut SocketSet<'_>,
    ) -> Vec<(SocketHandle, SocketAddr)> {
        // Drop sockets returned to Listen by a guest reset, including any
        // pending dial or connected host stream they still own.
        self.cleanup_closed(sockets);
        let mut requests = Vec::new();
        for (&handle, conn) in &mut self.connections {
            let socket = sockets.get_mut::<tcp::Socket>(handle);
            match &mut conn.upstream {
                UpstreamConnection::Waiting => {
                    if socket.state() == tcp::State::SynReceived {
                        requests.push((handle, conn.dst));
                    }
                }
                UpstreamConnection::Connecting(pending) => {
                    if socket.state() != tcp::State::SynReceived {
                        // The guest is no longer waiting for this dial.
                        conn.upstream = UpstreamConnection::Finished;
                        socket.abort();
                        continue;
                    }
                    let Some(result) = pending.take_result() else {
                        continue;
                    };

                    match result {
                        Ok(stream) => {
                            conn.upstream = UpstreamConnection::Connected(stream);
                            conn.proxy_connect.mark_connected();
                            socket.pause_synack(false);
                        }
                        Err(error) => {
                            tracing::debug!(dst = %conn.dst, %error, "upstream TCP connect failed before guest handshake");
                            conn.upstream = UpstreamConnection::Finished;
                            socket.abort();
                        }
                    }
                }
                UpstreamConnection::Deferred
                | UpstreamConnection::Finished
                | UpstreamConnection::Connected(_) => {}
            }
        }
        requests
    }

    /// Create a destination-bound socket using the policy's handshake mode.
    /// `src` and `dst` are guest-visible addresses; `mode` is the policy decision.
    /// Returns `false` when the mode rejects the connection or the budget is full.
    pub fn create_tcp_socket(
        &mut self,
        src: SocketAddr,
        dst: SocketAddr,
        network_policy: Arc<NetworkPolicy>,
        sockets: &mut SocketSet<'_>,
        mode: TcpAcceptMode,
    ) -> bool {
        self.create_socket(src, dst, network_policy, sockets, mode, None)
    }

    pub(crate) fn create_socket(
        &mut self,
        src: SocketAddr,
        dst: SocketAddr,
        network_policy: Arc<NetworkPolicy>,
        sockets: &mut SocketSet<'_>,
        mode: TcpAcceptMode,
        shared: Option<&SharedState>,
    ) -> bool {
        if matches!(mode, TcpAcceptMode::Reject) {
            return false;
        }

        let pause_synack = matches!(mode, TcpAcceptMode::WaitForUpstream);
        let policy_denied = matches!(mode, TcpAcceptMode::RespondWithDenial);
        if self
            .max_tcp_connections
            .is_some_and(|max| self.connections.len() >= max.get())
        {
            self.cleanup_closed(sockets);
            if self
                .max_tcp_connections
                .is_some_and(|max| self.connections.len() >= max.get())
            {
                self.rejected_connections = self.rejected_connections.saturating_add(1);
                return false;
            }
        }

        let mut socket = new_guest_socket(TCP_RX_BUF_SIZE, TCP_TX_BUF_SIZE, self.tcp_nagle);
        if pause_synack {
            socket.pause_synack(true);
        }

        // Listen on the specific destination IP + port. With any_ip mode,
        // binding to the IP ensures the correct socket accepts each SYN
        // when multiple connections target the same port on different IPs.
        let listen_endpoint = IpListenEndpoint {
            addr: Some(dst.ip().into()),
            port: dst.port(),
        };
        if socket.listen(listen_endpoint).is_err() {
            return false;
        }

        let handle = sockets.add(socket);

        // Create channel pairs for proxy task communication.
        //
        // smoltcp → proxy (guest sends data, proxy relays to server):
        let (to_proxy_tx, to_proxy_rx) = mpsc::channel(CHANNEL_CAPACITY);
        // proxy → smoltcp (server sends data, proxy relays to guest):
        let (from_proxy_tx, from_proxy_rx) = mpsc::channel(CHANNEL_CAPACITY);
        let proxy_connect = Arc::new(ProxyConnectState {
            dns_proxy: matches!(mode, TcpAcceptMode::DnsProxy),
            names: shared.map_or_else(Vec::new, |shared| shared.flow_hostnames(dst.ip())),
            ..ProxyConnectState::new()
        });

        self.connection_keys.insert((src, dst));
        self.connections.insert(
            handle,
            Connection {
                src,
                dst,
                to_proxy: Some(to_proxy_tx),
                from_proxy: from_proxy_rx,
                proxy_channels: Some(ProxyChannels {
                    from_smoltcp: to_proxy_rx,
                    to_smoltcp: from_proxy_tx,
                }),
                proxy_spawned: false,
                upstream: if pause_synack {
                    UpstreamConnection::Waiting
                } else {
                    UpstreamConnection::Deferred
                },
                proxy_connect,
                write_buf: None,
                read_buf: None,
                deferred_close: DeferredClose::default(),
                policy_denied,
                network_policy,
                evaluated_hostname: false,
                evaluated_tunnel: false,
            },
        );

        true
    }

    /// Earliest pending drain deadline for the network poll loop.
    pub(crate) fn deferred_close_delay(&self) -> Option<std::time::Duration> {
        self.connections
            .values()
            .filter_map(|conn| conn.deferred_close.poll_delay())
            .min()
    }

    /// Relay data between smoltcp sockets and proxy task channels.
    ///
    /// For each connection with a spawned proxy:
    /// - Reads data from the smoltcp socket and sends it to the proxy channel.
    /// - Receives data from the proxy channel and writes it to the smoltcp socket.
    pub fn relay_data(&mut self, sockets: &mut SocketSet<'_>) {
        let mut relay_buf = [0u8; RELAY_BUF_SIZE];

        for (&handle, conn) in &mut self.connections {
            if !conn.proxy_spawned {
                continue;
            }

            let socket = sockets.get_mut::<tcp::Socket>(handle);

            // Already torn down (e.g. abort fired on a previous pass).
            // Leave it for `cleanup_closed` to evict.
            if matches!(socket.state(), tcp::State::Closed) {
                conn.deferred_close = DeferredClose::default();
                continue;
            }

            // Detect proxy task exit: when the proxy drops its channel
            // ends, close the smoltcp socket so the guest gets a FIN.
            //
            // If the proxy attempted and failed to reach upstream,
            // an RST via `abort()` reports the upstream error. For flows
            // that required a hostname before dialing, the guest handshake
            // already succeeded, so this cannot guarantee address fallback.
            let proxy_exited = match &conn.to_proxy {
                Some(to_proxy) => to_proxy.is_closed(),
                // The guest already half-closed (sender dropped below), so
                // proxy exit is detected on the other channel instead: the
                // proxy drops its `to_smoltcp` sender when it returns.
                None => conn.from_proxy.is_closed(),
            };
            if proxy_exited {
                if matches!(
                    conn.proxy_connect.status(),
                    ProxyConnectStatus::UpstreamConnectFailed
                ) {
                    tracing::debug!(
                        src = %conn.src,
                        dst = %conn.dst,
                        "upstream connect failed; aborting smoltcp socket (RST to guest)"
                    );
                    socket.abort();
                    continue;
                }
                let queued_before = socket.send_queue();
                write_proxy_data(socket, conn);
                let written = socket.send_queue() - queued_before;
                conn.deferred_close
                    .finish(socket, conn.write_buf.is_some(), written);
                continue;
            }

            // smoltcp → proxy: flush read_buf first, then read from socket.
            if let Some(to_proxy) = &conn.to_proxy {
                if let Some(pending) = conn.read_buf.take()
                    && let Err(e) = to_proxy.try_send(pending)
                {
                    conn.read_buf = Some(e.into_inner());
                }

                if conn.read_buf.is_none() {
                    while socket.can_recv() {
                        match socket.recv_slice(&mut relay_buf) {
                            Ok(n) if n > 0 => {
                                let data = Bytes::copy_from_slice(&relay_buf[..n]);
                                if let Err(e) = to_proxy.try_send(data) {
                                    conn.read_buf = Some(e.into_inner());
                                    break;
                                }
                            }
                            _ => break,
                        }
                    }
                }

                // Guest half-close: the guest sent a FIN (CLOSE_WAIT) and
                // everything it sent has been relayed. Drop the sender so
                // the proxy task sees EOF and can shut down the guest →
                // server direction upstream. The server → guest direction
                // stays open; the socket is closed once the proxy task
                // exits (see `proxy_exited` above).
                if matches!(socket.state(), tcp::State::CloseWait)
                    && conn.read_buf.is_none()
                    && !socket.can_recv()
                {
                    conn.to_proxy = None;
                }
            }

            // proxy → smoltcp: write pending data, then drain channel.
            write_proxy_data(socket, conn);
        }
    }

    /// Collect newly-established connections that need proxy tasks.
    ///
    /// Returns a list of [`NewConnection`] structs containing the channel ends
    /// for the proxy task. The poll loop is responsible for spawning the task.
    pub fn take_new_connections(&mut self, sockets: &mut SocketSet<'_>) -> Vec<NewConnection> {
        let mut new = Vec::new();

        for (&handle, conn) in &mut self.connections {
            if conn.proxy_spawned {
                continue;
            }

            let socket = sockets.get_mut::<tcp::Socket>(handle);
            if matches!(
                socket.state(),
                tcp::State::Established | tcp::State::CloseWait
            ) {
                conn.proxy_spawned = true;

                if let Some(channels) = conn.proxy_channels.take() {
                    let upstream =
                        match std::mem::replace(&mut conn.upstream, UpstreamConnection::Finished) {
                            UpstreamConnection::Connected(stream) => Some(stream),
                            UpstreamConnection::Deferred
                            | UpstreamConnection::Finished
                            | UpstreamConnection::Waiting
                            | UpstreamConnection::Connecting(_) => None,
                        };

                    new.push(NewConnection {
                        upstream,
                        dst: conn.dst,
                        from_smoltcp: channels.from_smoltcp,
                        to_smoltcp: channels.to_smoltcp,
                        proxy_connect: conn.proxy_connect.clone(),
                        policy_denied: conn.policy_denied,
                        network_policy: conn.network_policy.clone(),
                    });
                }
            }
        }

        new
    }

    /// Record bounded-cardinality diagnostics once per maintenance interval.
    pub fn trace_stats(&self, sockets: &SocketSet<'_>) {
        if !tracing::enabled!(target: PROFILING_TARGET, tracing::Level::TRACE) {
            return;
        }
        let closing = self
            .connections
            .keys()
            .filter(|&&handle| {
                matches!(
                    sockets.get::<tcp::Socket>(handle).state(),
                    tcp::State::CloseWait
                        | tcp::State::FinWait1
                        | tcp::State::FinWait2
                        | tcp::State::Closing
                        | tcp::State::LastAck
                        | tcp::State::TimeWait
                )
            })
            .count();
        tracing::trace!(
            target: PROFILING_TARGET,
            limit = ?self.max_tcp_connections,
            tracked = self.connections.len(),
            closing,
            rejected_total = self.rejected_connections,
            socket_buffer_bytes = self.connections.len() * (TCP_RX_BUF_SIZE + TCP_TX_BUF_SIZE),
            "TCP connection budget"
        );
    }

    /// Remove closed connections and their sockets.
    ///
    /// Idle listeners represent failed/reset SYNs: this tracker never owns
    /// persistent listening sockets. Closed sockets with a remote endpoint
    /// still owe the guest an RST and must survive until smoltcp emits it.
    /// TIME_WAIT remains intact to reject delayed duplicate segments.
    pub fn cleanup_closed(&mut self, sockets: &mut SocketSet<'_>) {
        let keys = &mut self.connection_keys;
        self.connections.retain(|&handle, conn| {
            let socket = sockets.get::<tcp::Socket>(handle);
            if matches!(socket.state(), tcp::State::Closed | tcp::State::Listen)
                && socket.remote_endpoint().is_none()
            {
                keys.remove(&(conn.src, conn.dst));
                sockets.remove(handle);
                false
            } else {
                true
            }
        });
    }

    /// End every open connection that `denies` now refuses, given its destination and the
    /// TLS server name it presented: the guest gets an RST and the host-side proxy task's
    /// channels close, so it exits. Used when a running sandbox's policy narrows. Returns
    /// how many connections were ended. The predicate's final argument identifies a
    /// CONNECT target, which does not use the direct endpoint's DNS interception.
    pub fn abort_denied(
        &mut self,
        sockets: &mut SocketSet<'_>,
        current: &Arc<NetworkPolicy>,
        mut denies: impl FnMut(SocketAddr, HostnameSource<'_>) -> bool,
    ) -> usize {
        let mut ended = 0;
        for (&handle, conn) in self.connections.iter_mut() {
            let hostname = conn.proxy_connect.hostname();
            let tunnel = conn.proxy_connect.tunnel_destination.get().copied();
            if conn.proxy_connect.dns_proxy
                || conn.policy_denied
                || (Arc::ptr_eq(&conn.network_policy, current)
                    && (hostname.is_none() || conn.evaluated_hostname)
                    && (tunnel.is_none() || conn.evaluated_tunnel))
            {
                continue;
            }
            conn.network_policy = current.clone();
            conn.evaluated_hostname = hostname.is_some();
            conn.evaluated_tunnel = tunnel.is_some();
            let denied = match tunnel {
                Some(target) => {
                    denies(
                        conn.dst,
                        HostnameSource::Established {
                            names: &conn.proxy_connect.names,
                            sni: None,
                        },
                    ) || denies(target, conn.proxy_connect.policy_source(target, hostname))
                }
                None => denies(
                    conn.dst,
                    conn.proxy_connect.policy_source(conn.dst, hostname),
                ),
            };
            if !denied {
                continue;
            }
            conn.policy_denied = true;
            conn.proxy_connect.mark_policy_denied();
            if let Some(task) = conn.proxy_connect.task.get() {
                task.abort();
            }
            sockets.get_mut::<tcp::Socket>(handle).abort();
            conn.to_proxy = None;
            conn.from_proxy.close();
            conn.proxy_channels = None;
            ended += 1;
        }
        ended
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Try to write proxy data to the smoltcp socket.
fn write_proxy_data(socket: &mut tcp::Socket<'_>, conn: &mut Connection) {
    // First, try to finish writing any pending partial data.
    if let Some((data, offset)) = &mut conn.write_buf {
        if socket.can_send() {
            match socket.send_slice(&data[*offset..]) {
                Ok(written) => {
                    *offset += written;
                    if *offset >= data.len() {
                        conn.write_buf = None;
                    }
                }
                Err(_) => return,
            }
        } else {
            return;
        }
    }

    // Then drain the channel.
    while conn.write_buf.is_none() {
        match conn.from_proxy.try_recv() {
            Ok(data) => {
                if socket.can_send() {
                    match socket.send_slice(&data) {
                        Ok(written) if written < data.len() => {
                            conn.write_buf = Some((data, written));
                        }
                        Err(_) => {
                            conn.write_buf = Some((data, 0));
                        }
                        _ => {}
                    }
                } else {
                    conn.write_buf = Some((data, 0));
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
    use tokio::time::{Duration, advance};

    use crate::tcp::test_support::TestNetwork;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn exited_proxy_drains_slow_guest_and_times_out_only_when_stalled() {
        for stalled in [false, true] {
            let mut network = TestNetwork::new(true);
            let mut tracker = TcpConnectionTracker::new(None);
            assert!(tracker.create_tcp_socket(
                "10.0.0.1:12345".parse().unwrap(),
                "10.0.0.2:8099".parse().unwrap(),
                Arc::new(NetworkPolicy::allow_all()),
                &mut network.sockets,
                TcpAcceptMode::AcceptImmediately,
            ));
            for _ in 0..16 {
                network.poll();
            }
            let mut connections = tracker.take_new_connections(&mut network.sockets);
            assert_eq!(connections.len(), 1);
            let conn = connections.remove(0);
            conn.proxy_connect.mark_connected();
            let payload: Vec<u8> = (0..262144).map(|i| (i % 251) as u8).collect();
            for chunk in payload.chunks(16384) {
                conn.to_smoltcp
                    .try_send(Bytes::copy_from_slice(chunk))
                    .unwrap();
            }
            drop(conn);

            network
                .check_drain(|sockets| tracker.relay_data(sockets), &payload, stalled)
                .await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn outbound_relay_honors_nagle_override() {
        for nagle in [false, true] {
            // Time stays paused, so the guest's delayed ACK never fires.
            let mut network = TestNetwork::new(true);
            let mut tracker = TcpConnectionTracker::with_tcp_nagle(None, nagle);
            assert!(tracker.create_tcp_socket(
                "10.0.0.1:12345".parse().unwrap(),
                "10.0.0.2:8099".parse().unwrap(),
                Arc::new(NetworkPolicy::allow_all()),
                &mut network.sockets,
                TcpAcceptMode::AcceptImmediately,
            ));
            for _ in 0..16 {
                network.poll();
            }
            let mut connections = tracker.take_new_connections(&mut network.sockets);
            assert_eq!(connections.len(), 1);
            let conn = connections.remove(0);
            conn.proxy_connect.mark_connected();

            let received_before_ack = if nagle { 5 } else { 11 };
            for (chunk, received) in [(&b"first"[..], 5), (&b"second"[..], received_before_ack)] {
                conn.to_smoltcp
                    .try_send(Bytes::copy_from_slice(chunk))
                    .unwrap();
                for _ in 0..16 {
                    tracker.relay_data(&mut network.sockets);
                    network.poll();
                }
                assert_eq!(network.guest_recv_queue(), received);
            }

            // Once the guest can send its delayed ACK, either mode delivers the tail.
            advance(Duration::from_millis(50)).await;
            for _ in 0..16 {
                network.poll();
            }
            assert_eq!(network.guest_recv_queue(), 11);
        }
    }

    #[test]
    fn omitted_limit_tracks_more_than_the_previous_default() {
        let mut tracker = TcpConnectionTracker::new(None);
        let mut sockets = SocketSet::new(Vec::new());
        let dst = "198.51.100.1:443".parse().unwrap();
        for port in 10000..10300 {
            let src = SocketAddr::from(([192, 0, 2, 1], port));
            assert!(tracker.create_tcp_socket(
                src,
                dst,
                Arc::new(NetworkPolicy::allow_all()),
                &mut sockets,
                TcpAcceptMode::AcceptImmediately
            ));
        }
        assert_eq!(tracker.connections.len(), 300);
    }
}
