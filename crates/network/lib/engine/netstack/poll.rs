//! smoltcp interface setup, frame classification, and poll loop.
//!
//! This module contains the core networking event loop that runs on a
//! dedicated OS thread. It bridges guest ethernet frames (via
//! [`SmoltcpDevice`]) to smoltcp's TCP/IP stack and services connections
//! through tokio proxy tasks.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::Ordering;

#[cfg(windows)]
use msb_krun_utils::event::{EventSet, EventSource, WaitContext, WaitEvent};
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::time::Instant;

use smoltcp::wire::{
    EthernetAddress, EthernetFrame, EthernetProtocol, HardwareAddress, Icmpv4Packet, Icmpv4Repr,
    Icmpv6Packet, Icmpv6Repr, IpAddress, IpCidr, IpProtocol, Ipv4Packet, Ipv4Repr, Ipv6Packet,
    Ipv6Repr, TcpPacket, UdpPacket,
};
use tokio::runtime::Handle;
use tokio::sync::watch;

use crate::config::{ConnectionLimit, DnsConfig};
use crate::engine::dns::common::ports::DnsPortType;
use crate::engine::dns::{
    DnsConfigHandle,
    interceptor::DnsInterceptor,
    proxies::{dot::DotProxy, tcp::DnsTcpProxy},
};
use crate::engine::tls::{proxy::TlsProxy, state::TlsState};
use crate::icmp::relay::IcmpRelay;
use crate::network::NetworkSettings;
use crate::policy::{
    EgressEvaluation, HostnameSource, NetworkPolicy, NetworkPolicyHandle, Protocol,
};
use crate::ports::{BoundPublishedPorts, PortPublisher, PortPublisherHandle};
use crate::proxy::ResolvedOutboundProxy;
use crate::secrets::handle::SecretsHandle;
use crate::tcp::{
    connection::{TcpAcceptMode, TcpConnectionTracker},
    deny as tcp_deny,
    pending::PendingConnect,
    proxy::TcpProxy,
    upstream::UpstreamTcpTarget,
};
use crate::udp::fragments::{
    Ipv4UdpFragmentReassembler, Ipv6UdpFragmentReassembler, ReassembledUdpDatagram,
    is_ipv4_udp_fragment, is_ipv6_fragment, is_ipv6_udp_fragment,
};
use crate::udp::relay::UdpRelay;

use super::{device::SmoltcpDevice, shared::SharedState};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const CLEANUP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

/// Maximum number of guest ingress frames processed before re-checking for
/// live policy/settings updates and enforcement barriers.
const MAX_INGRESS_BATCH: usize = 64;

#[cfg(windows)]
const TX_WAKE_TOKEN: u64 = 1;

#[cfg(windows)]
const PROXY_WAKE_TOKEN: u64 = 2;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Result of classifying a guest ethernet frame before smoltcp processes it.
///
/// Pre-inspection allows the poll loop to:
/// - Create TCP sockets before smoltcp sees a SYN (preventing auto-RST).
/// - Handle non-DNS UDP outside smoltcp (smoltcp lacks wildcard port binding).
/// - Route DNS queries to the interception handler.
pub enum FrameAction {
    /// TCP SYN to a new destination — create a smoltcp socket before
    /// letting smoltcp process the frame.
    TcpSyn { src: SocketAddr, dst: SocketAddr },

    /// Non-DNS UDP datagram — handle entirely outside smoltcp via the UDP
    /// relay.
    UdpRelay { src: SocketAddr, dst: SocketAddr },

    /// DNS query (UDP to port 53) — let smoltcp's bound UDP socket handle it.
    Dns,

    /// IPv4 UDP fragment — reassemble before the UDP relay sees it.
    Ipv4UdpFragment,

    /// IPv6 UDP fragment — reassemble before the UDP relay sees it.
    Ipv6UdpFragment,

    /// IPv6 fragment for a protocol this relay cannot safely classify.
    Ipv6UnsupportedFragment,

    /// Everything else (ARP, NDP, ICMP, TCP data/ACK/FIN, etc.) — let
    /// smoltcp process normally.
    Passthrough,
}

/// Local ICMP echo reply plus the destination policy input it answers.
struct GatewayIcmpReply {
    dst: IpAddr,
    protocol: Protocol,
    frame: Vec<u8>,
}

/// RAII guard that registers the packet loop as servicing enforcement barriers.
struct EnforcementLoopGuard<'a> {
    shared: &'a SharedState,
}

impl Drop for EnforcementLoopGuard<'_> {
    fn drop(&mut self) {
        self.shared.end_enforcement_loop();
    }
}

/// Resolved network parameters for the poll loop. Created by
/// `SmoltcpNetwork::new()` from a resolved network configuration and sandbox slot.
pub struct PollLoopConfig {
    /// Gateway MAC address (smoltcp's identity on the virtual LAN).
    pub gateway_mac: [u8; 6],
    /// Guest MAC address.
    pub guest_mac: [u8; 6],
    /// Gateway addresses owned by the smoltcp virtual stack. Each family
    /// is `Some` when that family is active for this sandbox (host has a
    /// route, or the user supplied an explicit address).
    pub gateway: GatewayIps,
    /// Guest IPv4 address. `None` when IPv4 is inactive for this sandbox.
    pub guest_ipv4: Option<Ipv4Addr>,
    /// Guest IPv6 address. `None` when IPv6 is inactive for this sandbox.
    pub guest_ipv6: Option<Ipv6Addr>,
    /// IP-level MTU (e.g. 1500).
    pub mtu: usize,
}

/// Per-sandbox gateway addresses owned by the smoltcp virtual stack.
///
/// Each family is `Some` when active for this sandbox and `None` otherwise.
/// `resolve_host_dst` rewrites gateway-bound connections to loopback at dial time.
#[derive(Debug, Clone, Copy)]
pub struct GatewayIps {
    /// Gateway IPv4.
    pub ipv4: Option<Ipv4Addr>,
    /// Gateway IPv6.
    pub ipv6: Option<Ipv6Addr>,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Classify a raw ethernet frame for pre-inspection.
///
/// Uses smoltcp's wire module for zero-copy parsing. Returns
/// [`FrameAction::Passthrough`] for any frame that cannot be parsed or
/// doesn't match a special case.
pub fn classify_frame(frame: &[u8]) -> FrameAction {
    let Ok(eth) = EthernetFrame::new_checked(frame) else {
        return FrameAction::Passthrough;
    };

    match eth.ethertype() {
        EthernetProtocol::Ipv4 => classify_ipv4(eth.payload()),
        EthernetProtocol::Ipv6 => classify_ipv6(eth.payload()),
        _ => FrameAction::Passthrough, // ARP, etc.
    }
}

/// Create and configure the smoltcp [`Interface`].
///
/// The interface is configured as the **gateway**: it owns the gateway IP
/// addresses and responds to ARP/NDP for them. `any_ip` mode is enabled so
/// smoltcp accepts traffic destined for arbitrary remote IPs (not just the
/// gateway), combined with default routes.
pub fn create_interface(device: &mut SmoltcpDevice, config: &PollLoopConfig) -> Interface {
    let hw_addr = HardwareAddress::Ethernet(EthernetAddress(config.gateway_mac));
    let iface_config = Config::new(hw_addr);
    let mut iface = Interface::new(iface_config, device, smoltcp_now());

    // Configure gateway IP addresses for the active families.
    iface.update_ip_addrs(|addrs| {
        if let Some(ipv4) = config.gateway.ipv4 {
            addrs
                .push(IpCidr::new(IpAddress::Ipv4(ipv4), 30)) // 30 subnet: gateway + guest.
                .expect("failed to add gateway IPv4 address");
        }
        if let Some(ipv6) = config.gateway.ipv6 {
            addrs
                .push(IpCidr::new(IpAddress::Ipv6(ipv6), 64))
                .expect("failed to add gateway IPv6 address");
        }
    });

    // Default routes so smoltcp accepts traffic for all destinations.
    if let Some(ipv4) = config.gateway.ipv4 {
        iface
            .routes_mut()
            .add_default_ipv4_route(ipv4)
            .expect("failed to add default IPv4 route");
    }
    if let Some(ipv6) = config.gateway.ipv6 {
        iface
            .routes_mut()
            .add_default_ipv6_route(ipv6)
            .expect("failed to add default IPv6 route");
    }

    // Accept traffic destined for any IP, not just gateway addresses.
    iface.set_any_ip(true);

    iface
}

/// Main smoltcp poll loop. Runs on a dedicated OS thread.
///
/// Processes guest frames with pre-inspection, drives smoltcp's TCP/IP stack,
/// and sleeps via `poll(2)` between events.
///
/// # Phases per iteration
///
/// 1. **Drain guest frames** — pop from `tx_ring`, classify, pre-inspect.
/// 2. **smoltcp egress + maintenance** — transmit queued packets, run timers.
/// 3. **Service connections** — relay data between smoltcp sockets and proxy
///    tasks (added by later tasks).
/// 4. **Sleep** — wait on `tx_wake` + `proxy_wake` with smoltcp's requested
///    timeout.
///
/// # Arguments
///
/// * `shared` - Stack-wide shared state: `tx_ring` / `rx_ring` for the virtio-net boundary
///   and the wake eventfds.
/// * `config` - Resolved per-sandbox parameters (gateway / guest MAC + IPv4 + IPv6, MTU).
/// * `network_policy` - Live view of the user-provided egress policy. Evaluated against the sandbox's
///   gateway IPs (stored on [`SharedState`]) so `DestinationGroup::Host` rules match. Each
///   admission point loads the current snapshot, so a policy update applies to flows admitted
///   after it; a TCP connection keeps the snapshot it was admitted under.
/// * `platform_policy` - Optional host-owned policy floor. Traffic must pass both policies.
///   Unlike the tenant policy it is fixed for the lifetime of the sandbox.
/// * `dns_config` - DNS interception settings (block lists, upstreams, timeout).
/// * `tls_state` - Optional TLS MITM state; drives interception of intercepted ports and DoT
///   when present.
/// * `published_ports` - Host sockets for host → guest port publishes; the publisher accepts
///   inbound connections on them and forwards into the guest.
/// * `max_tcp_connections` - Optional cap on concurrent guest connections tracked by
///   [`TcpConnectionTracker`]; `None` uses the default.
/// * `max_udp_connections` - Optional cap on concurrent UDP relay sessions.
/// * `tokio_handle` - Runtime handle used for proxy tasks, DNS forwarding, port publishing,
///   and ICMP relays.
#[allow(clippy::too_many_arguments)]
pub fn smoltcp_poll_loop(
    shared: Arc<SharedState>,
    config: PollLoopConfig,
    network_policy: NetworkPolicy,
    platform_policy: Option<NetworkPolicy>,
    dns_config: DnsConfig,
    tls_state: Option<Arc<TlsState>>,
    published_ports: BoundPublishedPorts,
    strict: bool,
    max_tcp_connections: Option<NonZeroUsize>,
    max_udp_connections: Option<ConnectionLimit>,
    max_inbound_tcp_connections: Option<ConnectionLimit>,
    tokio_handle: tokio::runtime::Handle,
    secrets: SecretsHandle,
    outbound_proxy: Option<Arc<ResolvedOutboundProxy>>,
) {
    let settings = NetworkSettings {
        interception: tls_state,
        proxy: outbound_proxy,
        strict,
        tcp: max_tcp_connections.map(ConnectionLimit::Limited),
        udp: max_udp_connections,
        inbound: max_inbound_tcp_connections,
        ..Default::default()
    };
    let (_, updates) = watch::channel(Arc::new(settings));
    let policy_handle = NetworkPolicyHandle::new(network_policy);
    policy_handle.set_initial_strict(strict);
    run_poll_loop(
        shared,
        config,
        policy_handle,
        Default::default(),
        platform_policy,
        dns_config,
        Default::default(),
        published_ports,
        updates,
        tokio_handle,
        secrets,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_poll_loop(
    shared: Arc<SharedState>,
    config: PollLoopConfig,
    network_policy: NetworkPolicyHandle,
    port_publisher_handle: PortPublisherHandle,
    platform_policy: Option<NetworkPolicy>,
    dns_config: DnsConfig,
    dns_updates: DnsConfigHandle,
    published_ports: BoundPublishedPorts,
    mut updates: watch::Receiver<Arc<NetworkSettings>>,
    tokio_handle: Handle,
    secrets: SecretsHandle,
) {
    let mut device = SmoltcpDevice::new(shared.clone(), config.mtu);
    let mut iface = create_interface(&mut device, &config);
    let mut sockets = SocketSet::new(vec![]);
    let mut settings = updates.borrow_and_update().clone();
    let mut conn_tracker = TcpConnectionTracker::with_tcp_nagle(
        settings.tcp.and_then(ConnectionLimit::cap),
        shared.tcp_nagle,
    );

    // The DNS forwarder needs to know which IPs count as "the gateway"
    // (so it routes guest queries to those addresses through the
    // configured upstream) and a policy evaluator (so guest-chosen
    // `@target` resolvers are gated by egress rules just like any
    // other outbound).
    let gateway_ips: Arc<HashSet<IpAddr>> = Arc::new(
        config
            .gateway
            .ipv4
            .map(IpAddr::V4)
            .into_iter()
            .chain(config.gateway.ipv6.map(IpAddr::V6))
            .collect(),
    );
    // Gateway IPs must be on SharedState before any egress evaluation runs,
    // so `DestinationGroup::Host` rules can resolve to the right address.
    shared.set_gateway_ips(config.gateway.ipv4, config.gateway.ipv6);
    let platform_policy = platform_policy.map(Arc::new);

    let (mut dns_interceptor, dns_forwarder_handle) = DnsInterceptor::new(
        &mut sockets,
        dns_config,
        dns_updates,
        shared.clone(),
        &tokio_handle,
        gateway_ips,
        network_policy.clone(),
        platform_policy.clone(),
        config.gateway,
        config.gateway_mac,
        config.guest_mac,
    );
    let mut port_publisher = PortPublisher::with_live_controls(
        published_ports,
        port_publisher_handle,
        settings.inbound,
        config.guest_ipv4,
        config.guest_ipv6,
        config.gateway_mac,
        config.guest_mac,
        network_policy.clone(),
        shared.clone(),
        &tokio_handle,
    );
    let mut udp_relay = UdpRelay::new(
        shared.clone(),
        config.gateway_mac,
        config.guest_mac,
        config.mtu,
        tokio_handle.clone(),
        settings.proxy.clone(),
    );
    udp_relay.set_max_sessions(settings.udp.and_then(ConnectionLimit::cap));
    udp_relay.attach_dns_forwarder(dns_forwarder_handle.clone());
    let mut udp_fragments = Ipv4UdpFragmentReassembler::new();
    let mut ipv6_udp_fragments = Ipv6UdpFragmentReassembler::new();
    let icmp_relay = IcmpRelay::new(
        shared.clone(),
        config.gateway_mac,
        config.guest_mac,
        tokio_handle.clone(),
    );

    // Rate-limit cleanup operations: run at most once per second.
    let mut last_cleanup = std::time::Instant::now();

    // Wake sources for sleeping.
    #[cfg(unix)]
    let mut poll_fds = [
        libc::pollfd {
            fd: shared.tx_wake.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: shared.proxy_wake.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    shared.mark_enforcement_loop_starting();
    let _enforcement_guard = EnforcementLoopGuard { shared: &shared };
    #[cfg(windows)]
    let wait_context = match windows_stack_wait_context(&shared) {
        Ok(context) => context,
        Err(err) => {
            tracing::error!(error = %err, "network poll loop: failed to create wait context");
            return;
        }
    };

    shared.begin_enforcement_loop();
    let mut last_policy = network_policy.load();
    let mut last_applied_gen = 0u64;
    loop {
        // Snapshot policy, settings, and enforcement generation together under the
        // enforcement read lock so a combined update never tears across rules and settings.
        let (current_policy, settings_changed, seen_gen) = {
            let guard = network_policy.read_guard();
            let changed = if updates.has_changed().unwrap_or(false) {
                settings = updates.borrow_and_update().clone();
                true
            } else {
                false
            };
            let seen_gen = shared.published_enforcement_gen();
            (Arc::clone(&guard.policy), changed, seen_gen)
        };
        if settings_changed {
            conn_tracker.set_limit(settings.tcp.and_then(ConnectionLimit::cap));
            port_publisher.set_limit(settings.inbound.and_then(ConnectionLimit::cap));
            udp_relay.set_max_sessions(settings.udp.and_then(ConnectionLimit::cap));
            udp_relay.set_proxy(settings.proxy.clone());
        }
        let tls_state = &settings.interception;
        let outbound_proxy = &settings.proxy;
        let strict = settings.strict;
        let now = smoltcp_now();

        let policy_changed = !Arc::ptr_eq(&last_policy, &current_policy);
        let identity_changed = conn_tracker.take_identity_dirty();
        let mut aborted_any = false;
        if policy_changed || identity_changed {
            // Revisit active outbound flows only when the policy or a flow's discovered
            // SNI/CONNECT identity changed since the previous pass.
            let ended =
                conn_tracker.abort_denied(&mut sockets, &current_policy, |destination, source| {
                    matches!(
                        current_policy.evaluate_egress_with_source(
                            destination,
                            Protocol::Tcp,
                            &shared,
                            source
                        ),
                        EgressEvaluation::Deny
                    )
                });
            aborted_any |= ended > 0;
        }
        if policy_changed {
            port_publisher.revoke_denied(&mut sockets, &current_policy, &shared);
            udp_relay.revoke_denied(|destination, names| {
                current_policy.evaluate_egress_with_source(
                    destination,
                    Protocol::Udp,
                    &shared,
                    HostnameSource::Established { names, sni: None },
                ) == EgressEvaluation::Deny
            });
            port_publisher.revoke_udp_denied(&current_policy, &shared);
            last_policy = Arc::clone(&current_policy);
            aborted_any = true;
        }
        if aborted_any {
            loop {
                let result = iface.poll_egress(now, &mut device, &mut sockets);
                if matches!(result, smoltcp::iface::PollResult::None) {
                    break;
                }
            }
            if device.frames_emitted.swap(false, Ordering::Relaxed) {
                shared.rx_wake.wake();
            }
        }
        if seen_gen > last_applied_gen {
            shared.mark_enforcement_applied(seen_gen);
            last_applied_gen = seen_gen;
        }

        // ── Phase 1: Drain a bounded batch of guest frames with pre-inspection ──
        let mut drained = 0usize;
        let mut more_frames = false;
        while let Some(frame) = device.stage_next_frame() {
            if handle_gateway_icmp_echo(
                frame,
                &config,
                &shared,
                &current_policy,
                platform_policy.as_deref(),
            ) {
                device.drop_staged_frame();
                drained += 1;
                if drained >= MAX_INGRESS_BATCH {
                    more_frames = true;
                    break;
                }
                continue;
            }

            if icmp_relay.relay_outbound_if_echo(
                frame,
                &config,
                &current_policy,
                platform_policy.as_deref(),
            ) {
                device.drop_staged_frame();
                drained += 1;
                if drained >= MAX_INGRESS_BATCH {
                    more_frames = true;
                    break;
                }
                continue;
            }

            match classify_frame(frame) {
                FrameAction::TcpSyn { src, dst } => {
                    let network_policy = Arc::clone(&current_policy);

                    let accept_mode = match DnsPortType::from_tcp(dst.port()) {
                        // Plain DNS: the interceptor enforces policy at
                        // the application layer (block list + rebind
                        // protection); bypass the network egress check.
                        DnsPortType::Dns => TcpAcceptMode::DnsProxy,
                        // DoT: intercept only when TLS MITM is
                        // configured. Without it, the block list can't
                        // apply (traffic is encrypted end-to-end), so
                        // we refuse to force a fall-back to plain
                        // TCP/53. When TLS MITM is configured, bypass
                        // egress policy the same way plain DNS does —
                        // policy for the upstream resolver is applied
                        // per query by the forwarder.
                        DnsPortType::EncryptedDns => {
                            if tls_state.is_some() {
                                TcpAcceptMode::DnsProxy
                            } else {
                                tracing::debug!(%dst, "DoT port refused (TLS interception not configured); stub should fall back to TCP/53");
                                TcpAcceptMode::Reject
                            }
                        }
                        // Alternative DNS protocol we can't proxy:
                        // refuse outright — no socket means smoltcp
                        // emits RST, which the guest's stub treats as
                        // "upstream unavailable" and falls back to
                        // plain TCP/53.
                        DnsPortType::AlternativeDns => {
                            tracing::debug!(%dst, "alternative-DNS TCP port refused; stub should fall back to TCP/53");
                            TcpAcceptMode::Reject
                        }
                        // Other: regular outbound — defer Domain rules to first-flight;
                        // accept unless an IP-layer rule denies.
                        DnsPortType::Other => {
                            let platform_allows = platform_policy.as_deref().is_none_or(|policy| {
                                policy
                                    .evaluate_egress(dst, Protocol::Tcp, &shared)
                                    .is_allow()
                            });
                            let evaluation = network_policy.evaluate_egress_with_source(
                                dst,
                                Protocol::Tcp,
                                &shared,
                                HostnameSource::Deferred,
                            );

                            match (platform_allows, evaluation) {
                                (false, _) => TcpAcceptMode::Reject,
                                (true, EgressEvaluation::Allow) => TcpAcceptMode::WaitForUpstream,
                                // Hostname rules need guest bytes before they
                                // can authorize a host connection.
                                (true, EgressEvaluation::DeferUntilHostname) => {
                                    TcpAcceptMode::AcceptImmediately
                                }
                                // Only default denies may receive an HTTP
                                // response; explicit denies remain resets.
                                (true, EgressEvaluation::Deny)
                                    if shared.http_deny_response_enabled()
                                        && tcp_deny::answers_denied_http(
                                            dst.port(),
                                            tls_state.as_deref(),
                                        )
                                        && network_policy.egress_denied_by_default(
                                            dst,
                                            Protocol::Tcp,
                                            &shared,
                                            HostnameSource::Deferred,
                                        ) =>
                                {
                                    TcpAcceptMode::RespondWithDenial
                                }
                                (true, EgressEvaluation::Deny) => TcpAcceptMode::Reject,
                            }
                        }
                    };
                    // A reset can return a passive socket to Listen. Retire it
                    // before another SYN can reuse its previous host connection,
                    // including when both packets arrive in the same batch.
                    conn_tracker.cleanup_closed(&mut sockets);
                    if !conn_tracker.has_socket_for(&src, &dst) {
                        conn_tracker.create_socket(
                            src,
                            dst,
                            network_policy,
                            &mut sockets,
                            accept_mode,
                            Some(&shared),
                        );
                        shared.set_outbound_tcp_rejected(conn_tracker.rejected_connections());
                    }

                    // smoltcp validates the packet before any host-side dial.
                    // A paused socket accepts SYN but withholds SYN-ACK.
                    iface.poll_ingress_single(now, &mut device, &mut sockets);
                }

                FrameAction::UdpRelay { src, dst } => {
                    relay_udp_frame(
                        frame,
                        src,
                        dst,
                        &config,
                        &current_policy,
                        platform_policy.as_deref(),
                        &shared,
                        &mut port_publisher,
                        tls_state.as_deref(),
                        strict,
                        &mut udp_relay,
                    );
                    device.drop_staged_frame();
                }

                FrameAction::Ipv4UdpFragment => {
                    if let Some(datagram) = udp_fragments.push(frame) {
                        handle_reassembled_udp_datagram(
                            datagram,
                            &mut device,
                            &mut iface,
                            now,
                            &mut sockets,
                            &config,
                            &current_policy,
                            platform_policy.as_deref(),
                            &shared,
                            &mut port_publisher,
                            tls_state.as_deref(),
                            strict,
                            &mut udp_relay,
                        );
                    } else {
                        device.drop_staged_frame();
                    }
                }

                FrameAction::Ipv6UdpFragment => {
                    if let Some(datagram) = ipv6_udp_fragments.push(frame) {
                        handle_reassembled_udp_datagram(
                            datagram,
                            &mut device,
                            &mut iface,
                            now,
                            &mut sockets,
                            &config,
                            &current_policy,
                            platform_policy.as_deref(),
                            &shared,
                            &mut port_publisher,
                            tls_state.as_deref(),
                            strict,
                            &mut udp_relay,
                        );
                    } else {
                        device.drop_staged_frame();
                    }
                }

                FrameAction::Ipv6UnsupportedFragment => {
                    // Fragmented UDP is only forwarded after reassembly and policy evaluation.
                    // Other fragmented IPv6 traffic is dropped rather than passed through with
                    // an unknown transport tuple.
                    device.drop_staged_frame();
                }

                FrameAction::Dns | FrameAction::Passthrough => {
                    // ARP, ICMP, DNS (port 53), TCP data — smoltcp handles.
                    iface.poll_ingress_single(now, &mut device, &mut sockets);
                }
            }
            drained += 1;
            if drained >= MAX_INGRESS_BATCH {
                more_frames = true;
                break;
            }
        }

        for (handle, dst) in conn_tracker.poll_connects(&mut sockets) {
            let target = resolve_tcp_host_target(dst, config.gateway);
            let proxy = ResolvedOutboundProxy::select_for_destination(
                outbound_proxy,
                dst,
                target.primary(),
            );
            let pending = PendingConnect::start(target, proxy, shared.clone(), &tokio_handle);
            conn_tracker.track_connect(handle, pending);
        }

        // ── Phase 2: Ingress egress + maintenance ─────────────────────────
        // Flush frames generated by Phase 1 ingress (ACKs, SYN-ACKs, etc.)
        // before relaying data so smoltcp has up-to-date state.
        loop {
            let result = iface.poll_egress(now, &mut device, &mut sockets);
            if matches!(result, smoltcp::iface::PollResult::None) {
                break;
            }
        }
        iface.poll_maintenance(now);

        // Coalesced wake: if Phase 1/2 emitted any frames, wake the
        // NetWorker once instead of per-frame.
        if device.frames_emitted.swap(false, Ordering::Relaxed) {
            shared.rx_wake.wake();
        }

        // ── Phase 3: Service connections + relay data ────────────────────
        // Relay proxy data INTO smoltcp sockets first, then a single egress
        // pass flushes everything. This eliminates the former "Phase 2b"
        // double-egress pattern.
        conn_tracker.relay_data(&mut sockets);
        dns_interceptor.process(&mut sockets);

        // Accept queued inbound connections from published port listeners.
        port_publisher.accept_inbound(&mut iface, &mut sockets, &shared, &tokio_handle);
        port_publisher.relay_data(&mut sockets);

        // Detect newly-established connections and spawn proxy tasks.
        let new_conns = conn_tracker.take_new_connections(&mut sockets);
        for conn in new_conns {
            conn.proxy_connect
                .follow_policy(network_policy.clone(), platform_policy.clone());
            let proxy_connect = conn.proxy_connect.clone();
            if conn.policy_denied {
                // Accepted only to answer 403; never dials upstream.
                tcp_deny::spawn_deny_responder(
                    &tokio_handle,
                    conn.dst,
                    conn.from_smoltcp,
                    conn.to_smoltcp,
                    shared.clone(),
                    tls_state.clone(),
                    conn.proxy_connect,
                );
                continue;
            }
            if conn.dst.port() == 53 {
                // DNS proxies have no guest-visible
                // "upstream-unreachable" failure mode — even an
                // upstream DNS failure yields SERVFAIL responses
                // rather than a silently-closed connection. Mark the
                // connection as connected so normal task exit
                // produces FIN, not RST.
                conn.proxy_connect.mark_connected();

                // DNS over TCP: route through the same forwarder the UDP
                // path uses. The forwarder applies the domain block list
                // and rebind protection to every query and routes
                // upstream based on `conn.dst.ip()` — the configured
                // upstream for queries to the gateway, direct forward
                // to the chosen `@target` (subject to egress policy)
                // otherwise. No gateway→loopback rewrite here: the
                // forwarder dials the configured upstream, not the
                // gateway.
                let proxy = DnsTcpProxy::new(
                    conn.dst,
                    conn.from_smoltcp,
                    conn.to_smoltcp,
                    dns_forwarder_handle.clone(),
                    shared.clone(),
                );
                let wake = shared.clone();
                proxy_connect.track_task(
                    tokio_handle
                        .spawn(async move {
                            proxy.run().await;
                            wake.proxy_wake.wake();
                        })
                        .abort_handle(),
                );
                continue;
            }
            if conn.dst.port() == 853 {
                let Some(tls_state) = tls_state else {
                    conn.proxy_connect.mark_policy_denied();
                    continue;
                };
                // Same "always upstream-connected" reasoning as plain DNS over TCP.
                conn.proxy_connect.mark_connected();

                // DNS over TLS: terminate TLS at the gateway with a
                // per-domain cert, hand the inner DNS frames to the
                // same forwarder plain DNS uses. Policy for the
                // chosen `@target` resolver is applied per-query by
                // the forwarder (block list + rebind + egress).
                let proxy = DotProxy::new(
                    conn.dst,
                    conn.from_smoltcp,
                    conn.to_smoltcp,
                    dns_forwarder_handle.clone(),
                    tls_state.clone(),
                    shared.clone(),
                );
                let wake = shared.clone();
                proxy_connect.track_task(
                    tokio_handle
                        .spawn(async move {
                            proxy.run().await;
                            wake.proxy_wake.wake();
                        })
                        .abort_handle(),
                );
                continue;
            }
            if let Some(tls_state) = tls_state
                && tls_state
                    .config
                    .intercepted_ports
                    .contains(&conn.dst.port())
            {
                // TLS-intercepted port — spawn TLS MITM proxy.
                let connect_target = resolve_tcp_host_target(conn.dst, config.gateway);
                let connection_outbound_proxy = ResolvedOutboundProxy::select_for_destination(
                    outbound_proxy,
                    conn.dst,
                    connect_target.primary(),
                );
                let proxy = TlsProxy::new(
                    conn.upstream,
                    conn.dst,
                    connect_target,
                    conn.from_smoltcp,
                    conn.to_smoltcp,
                    shared.clone(),
                    tls_state.clone(),
                    Arc::clone(&current_policy),
                    strict,
                    conn.proxy_connect,
                    connection_outbound_proxy,
                    dns_forwarder_handle.clone(),
                );
                proxy_connect.track_task(tokio_handle.spawn(proxy.run()).abort_handle());
                continue;
            }
            // Plain TCP proxy.
            let connect_target = resolve_tcp_host_target(conn.dst, config.gateway);
            let connection_outbound_proxy = ResolvedOutboundProxy::select_for_destination(
                outbound_proxy,
                conn.dst,
                connect_target.primary(),
            );
            let proxy = TcpProxy::new(
                conn.upstream,
                conn.dst,
                connect_target,
                conn.from_smoltcp,
                conn.to_smoltcp,
                shared.clone(),
                Arc::clone(&current_policy),
                // Load the current snapshot per connection so live secret
                // updates apply to traffic the guest starts afterwards.
                secrets.load(),
                tls_state.clone(),
                strict,
                conn.proxy_connect,
                connection_outbound_proxy,
                dns_forwarder_handle.clone(),
            );
            proxy_connect.track_task(tokio_handle.spawn(proxy.run()).abort_handle());
        }

        // Periodic cleanup is the idle fallback. TCP creation also reclaims
        // completed flows when the table is full, before rejecting a new SYN.
        if last_cleanup.elapsed() >= CLEANUP_INTERVAL {
            conn_tracker.cleanup_closed(&mut sockets);
            conn_tracker.trace_stats(&sockets);
            port_publisher.cleanup_closed(&mut sockets);
            udp_relay.cleanup_expired();
            udp_fragments.cleanup_expired();
            ipv6_udp_fragments.cleanup_expired();
            shared.cleanup_resolved_hostnames();
            last_cleanup = std::time::Instant::now();
        }

        // ── Phase 4: Flush relay data + sleep ────────────────────────────
        // Single egress pass flushes all data written by Phase 3.
        loop {
            let result = iface.poll_egress(now, &mut device, &mut sockets);
            if matches!(result, smoltcp::iface::PollResult::None) {
                break;
            }
        }

        // Coalesced wake: if Phase 3/4 emitted any frames, wake once.
        if device.frames_emitted.swap(false, Ordering::Relaxed) {
            shared.rx_wake.wake();
        }

        let stack_delay = iface
            .poll_delay(now, &sockets)
            .map(|delay| std::time::Duration::from_millis(delay.total_millis()));

        // Packet/proxy events wake us immediately. Otherwise sleep to the next
        // actual deadline, including cleanup even when the stack timer is later.
        let pending_enforcement = shared.published_enforcement_gen() > last_applied_gen;
        let timeout_ms = if more_frames || pending_enforcement {
            0
        } else {
            poll_timeout_ms(
                stack_delay,
                conn_tracker.deferred_close_delay(),
                port_publisher.next_deadline_delay(),
                CLEANUP_INTERVAL.saturating_sub(last_cleanup.elapsed()),
            )
        };

        #[cfg(unix)]
        sleep_until_stack_wake(&shared, timeout_ms, &mut poll_fds);
        #[cfg(windows)]
        sleep_until_stack_wake_windows(&shared, timeout_ms, &wait_context);
    }
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

/// Bound sleep by every maintenance deadline without polling an idle stack.
fn poll_timeout_ms(
    stack_delay: Option<std::time::Duration>,
    connection_close_delay: Option<std::time::Duration>,
    port_close_delay: Option<std::time::Duration>,
    cleanup_delay: std::time::Duration,
) -> i32 {
    let delay = [stack_delay, connection_close_delay, port_close_delay]
        .into_iter()
        .flatten()
        .fold(cleanup_delay, std::cmp::min);
    // Round up fractional milliseconds to avoid spinning just before cleanup.
    // A deadline that is already due still requests an immediate poll.
    delay.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32
}

#[cfg(unix)]
fn sleep_until_stack_wake(shared: &SharedState, timeout_ms: i32, poll_fds: &mut [libc::pollfd; 2]) {
    // SAFETY: poll_fds is a valid array of pollfd structs with valid fds.
    unsafe {
        libc::poll(
            poll_fds.as_mut_ptr(),
            poll_fds.len() as libc::nfds_t,
            timeout_ms,
        );
    }

    if poll_fds[0].revents & libc::POLLIN != 0 {
        shared.tx_wake.drain();
    }
    if poll_fds[1].revents & libc::POLLIN != 0 {
        shared.proxy_wake.drain();
    }
}

#[cfg(windows)]
fn windows_stack_wait_context(shared: &SharedState) -> std::io::Result<WaitContext> {
    let mut context = WaitContext::new();
    context.add(
        EventSource::waitable_handle(shared.tx_wake.as_raw_handle(), TX_WAKE_TOKEN),
        EventSet::IN,
    )?;
    context.add(
        EventSource::waitable_handle(shared.proxy_wake.as_raw_handle(), PROXY_WAKE_TOKEN),
        EventSet::IN,
    )?;
    Ok(context)
}

#[cfg(windows)]
fn sleep_until_stack_wake_windows(
    shared: &SharedState,
    timeout_ms: i32,
    wait_context: &WaitContext,
) {
    let mut events = [WaitEvent::default(); 2];
    let count = match wait_context.wait(timeout_ms, &mut events) {
        Ok(count) => count,
        Err(err) => {
            tracing::warn!(error = %err, "network poll loop: wait failed");
            return;
        }
    };

    for event in events.iter().take(count) {
        match event.token() {
            TX_WAKE_TOKEN => shared.tx_wake.drain(),
            PROXY_WAKE_TOKEN => shared.proxy_wake.drain(),
            token => tracing::warn!(token, "network poll loop: unknown wake token"),
        }
    }
}

/// Apply the common non-DNS UDP dispatch path to a complete guest datagram.
#[allow(clippy::too_many_arguments)]
fn relay_udp_frame(
    frame: &[u8],
    src: SocketAddr,
    dst: SocketAddr,
    config: &PollLoopConfig,
    network_policy: &NetworkPolicy,
    platform_policy: Option<&NetworkPolicy>,
    shared: &Arc<SharedState>,
    port_publisher: &mut PortPublisher,
    tls_state: Option<&TlsState>,
    strict: bool,
    udp_relay: &mut UdpRelay,
) {
    if port_publisher.relay_udp_outbound(frame, src, dst) {
        return;
    }

    // QUIC blocking: drop UDP to intercepted ports when TLS interception is active.
    if let Some(tls) = tls_state
        && tls.config.intercepted_ports.contains(&dst.port())
        && tls.config.block_quic_on_intercept
    {
        return;
    }

    match DnsPortType::from_udp(dst.port()) {
        // Dns: unreachable here — classify_transport routes UDP/53 to
        // FrameAction::Dns, not UdpRelay. Defensive drop covers regressions.
        DnsPortType::Dns | DnsPortType::EncryptedDns => return,
        // Alternative DNS protocols on well-known UDP ports are dropped —
        // forces fall-back to UDP/53.
        DnsPortType::AlternativeDns => {
            tracing::debug!(%dst, "alternative-DNS UDP port dropped; stub should fall back to UDP/53");
            return;
        }
        DnsPortType::Other => {}
    }

    // Policy is applied after reassembly, when the UDP destination port is
    // known. Each outgoing datagram loads the current snapshot: UDP has no
    // handshake to admit, so there is no flow to pin a policy to. Reply
    // sessions are revoked when a policy update denies their destination.
    if platform_policy.is_some_and(|platform| {
        platform
            .evaluate_egress(dst, Protocol::Udp, shared)
            .is_deny()
    }) {
        return;
    }

    let decision = network_policy.evaluate_cached_egress(dst, Protocol::Udp, shared);
    if decision.action.is_deny() {
        return;
    }
    if strict && decision.allowed_by_hostname {
        tracing::debug!(%dst, "UDP egress denied by strict hostname policy");
        return;
    }

    // Resolve the host-side destination for the dial. `dst` stays unchanged so
    // reply frames are stamped with the IP the guest expects.
    let host_dst = resolve_host_dst(dst, config.gateway);
    udp_relay.relay_allowed(frame, src, dst, host_dst, |names| {
        let source = names.map_or(HostnameSource::CacheOnly, |names| {
            HostnameSource::Established { names, sni: None }
        });
        network_policy.evaluate_egress_with_source(dst, Protocol::Udp, shared, source)
            != EgressEvaluation::Deny
    });
}

/// Dispatch a complete datagram produced by fragment reassembly.
#[allow(clippy::too_many_arguments)]
fn handle_reassembled_udp_datagram(
    datagram: ReassembledUdpDatagram,
    device: &mut SmoltcpDevice,
    iface: &mut Interface,
    now: Instant,
    sockets: &mut SocketSet<'_>,
    config: &PollLoopConfig,
    network_policy: &NetworkPolicy,
    platform_policy: Option<&NetworkPolicy>,
    shared: &Arc<SharedState>,
    port_publisher: &mut PortPublisher,
    tls_state: Option<&TlsState>,
    strict: bool,
    udp_relay: &mut UdpRelay,
) {
    if DnsPortType::from_udp(datagram.dst.port()) == DnsPortType::Dns {
        device.replace_staged_frame(datagram.frame);
        iface.poll_ingress_single(now, device, sockets);
        return;
    }

    relay_udp_frame(
        &datagram.frame,
        datagram.src,
        datagram.dst,
        config,
        network_policy,
        platform_policy,
        shared,
        port_publisher,
        tls_state,
        strict,
        udp_relay,
    );
    device.drop_staged_frame();
}

/// Resolve host-side TCP destination candidates for a guest connection.
///
/// A guest connection to either gateway family first dials the matching host
/// loopback address, then may fall back to the other loopback family. Regular
/// outbound destinations have no fallback.
fn resolve_tcp_host_target(dst: SocketAddr, gateway: GatewayIps) -> UpstreamTcpTarget {
    let port = dst.port();
    match dst.ip() {
        IpAddr::V4(v4) if gateway.ipv4 == Some(v4) => UpstreamTcpTarget::with_fallback(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port),
        ),
        IpAddr::V6(v6) if gateway.ipv6 == Some(v6) => UpstreamTcpTarget::with_fallback(
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        ),
        _ => UpstreamTcpTarget::direct(dst),
    }
}

/// Map a guest-wire UDP destination to its host-socket equivalent.
///
/// Gateway IPs rewrite to loopback (`127.0.0.1` / `::1`); everything else
/// passes through.
///
/// # Arguments
///
/// * `dst` - Destination from the guest's packet.
/// * `gateway` - Per-sandbox gateway IPs that trigger the loopback rewrite.
pub(crate) fn resolve_host_dst(dst: SocketAddr, gateway: GatewayIps) -> SocketAddr {
    match dst.ip() {
        IpAddr::V4(v4) if gateway.ipv4 == Some(v4) => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), dst.port())
        }
        IpAddr::V6(v6) if gateway.ipv6 == Some(v6) => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), dst.port())
        }
        _ => dst,
    }
}

/// Get the current time as a smoltcp [`Instant`] using a monotonic clock.
///
/// Uses `std::time::Instant` (monotonic) instead of `SystemTime` (wall
/// clock) to avoid issues with NTP clock step corrections that could
/// cause smoltcp timers to misbehave.
fn smoltcp_now() -> Instant {
    static EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let epoch = EPOCH.get_or_init(std::time::Instant::now);
    let elapsed = epoch.elapsed();
    Instant::from_millis(elapsed.as_millis() as i64)
}

/// Reply locally to ICMP echo requests aimed at the sandbox gateway.
///
/// `any_ip` is required so smoltcp accepts guest traffic for arbitrary remote
/// destinations, but that would make smoltcp's automatic ICMP echo replies
/// spoof remote hosts. Handle only the real gateway IPs here and leave all
/// other ICMP traffic untouched.
fn handle_gateway_icmp_echo(
    frame: &[u8],
    config: &PollLoopConfig,
    shared: &SharedState,
    network_policy: &NetworkPolicy,
    platform_policy: Option<&NetworkPolicy>,
) -> bool {
    let Ok(eth) = EthernetFrame::new_checked(frame) else {
        return false;
    };

    let reply = match eth.ethertype() {
        EthernetProtocol::Ipv4 => gateway_icmpv4_echo_reply(&eth, config),
        EthernetProtocol::Ipv6 => gateway_icmpv6_echo_reply(&eth, config),
        _ => None,
    };
    let Some(reply) = reply else {
        return false;
    };

    // This path bypasses the normal proxy evaluators, so it must independently
    // satisfy both the tenant policy and the optional host-owned policy floor.
    let tenant_denied = network_policy
        .evaluate_egress_ip(reply.dst, reply.protocol, shared)
        .is_deny();
    let platform_denied = platform_policy.is_some_and(|platform| {
        platform
            .evaluate_egress_ip(reply.dst, reply.protocol, shared)
            .is_deny()
    });
    if tenant_denied || platform_denied {
        tracing::debug!(
            dst = %reply.dst,
            tenant_denied,
            platform_denied,
            "gateway ICMP echo denied by policy",
        );
        return true;
    }

    shared.push_rx_frame_and_wake(reply.frame);

    true
}

/// Build an IPv4 ICMP echo reply when the guest pings the gateway IPv4.
fn gateway_icmpv4_echo_reply(
    eth: &EthernetFrame<&[u8]>,
    config: &PollLoopConfig,
) -> Option<GatewayIcmpReply> {
    let gateway_ipv4 = config.gateway.ipv4?;
    let ipv4 = Ipv4Packet::new_checked(eth.payload()).ok()?;
    if ipv4.dst_addr() != gateway_ipv4 || ipv4.next_header() != IpProtocol::Icmp {
        return None;
    }

    let icmp = Icmpv4Packet::new_checked(ipv4.payload()).ok()?;
    let Icmpv4Repr::EchoRequest {
        ident,
        seq_no,
        data,
    } = Icmpv4Repr::parse(&icmp, &smoltcp::phy::ChecksumCapabilities::default()).ok()?
    else {
        return None;
    };

    let ipv4_repr = Ipv4Repr {
        src_addr: gateway_ipv4,
        dst_addr: ipv4.src_addr(),
        next_header: IpProtocol::Icmp,
        payload_len: 8 + data.len(),
        hop_limit: 64,
    };
    let icmp_repr = Icmpv4Repr::EchoReply {
        ident,
        seq_no,
        data,
    };
    let mut reply = vec![0u8; 14 + ipv4_repr.buffer_len() + icmp_repr.buffer_len()];

    let mut reply_eth = EthernetFrame::new_unchecked(&mut reply);
    reply_eth.set_src_addr(EthernetAddress(config.gateway_mac));
    reply_eth.set_dst_addr(eth.src_addr());
    reply_eth.set_ethertype(EthernetProtocol::Ipv4);

    ipv4_repr.emit(
        &mut Ipv4Packet::new_unchecked(&mut reply[14..34]),
        &smoltcp::phy::ChecksumCapabilities::default(),
    );
    icmp_repr.emit(
        &mut Icmpv4Packet::new_unchecked(&mut reply[34..]),
        &smoltcp::phy::ChecksumCapabilities::default(),
    );

    Some(GatewayIcmpReply {
        dst: IpAddr::V4(gateway_ipv4),
        protocol: Protocol::Icmpv4,
        frame: reply,
    })
}

/// Build an IPv6 ICMP echo reply when the guest pings the gateway IPv6.
fn gateway_icmpv6_echo_reply(
    eth: &EthernetFrame<&[u8]>,
    config: &PollLoopConfig,
) -> Option<GatewayIcmpReply> {
    let gateway_ipv6 = config.gateway.ipv6?;
    let ipv6 = Ipv6Packet::new_checked(eth.payload()).ok()?;
    if ipv6.dst_addr() != gateway_ipv6 || ipv6.next_header() != IpProtocol::Icmpv6 {
        return None;
    }

    let icmp = Icmpv6Packet::new_checked(ipv6.payload()).ok()?;
    let Icmpv6Repr::EchoRequest {
        ident,
        seq_no,
        data,
    } = Icmpv6Repr::parse(
        &ipv6.src_addr(),
        &ipv6.dst_addr(),
        &icmp,
        &smoltcp::phy::ChecksumCapabilities::default(),
    )
    .ok()?
    else {
        return None;
    };

    let ipv6_repr = Ipv6Repr {
        src_addr: gateway_ipv6,
        dst_addr: ipv6.src_addr(),
        next_header: IpProtocol::Icmpv6,
        payload_len: icmp_repr_buffer_len_v6(data),
        hop_limit: 64,
    };
    let icmp_repr = Icmpv6Repr::EchoReply {
        ident,
        seq_no,
        data,
    };
    let ipv6_hdr_len = 40;
    let mut reply = vec![0u8; 14 + ipv6_hdr_len + icmp_repr.buffer_len()];

    let mut reply_eth = EthernetFrame::new_unchecked(&mut reply);
    reply_eth.set_src_addr(EthernetAddress(config.gateway_mac));
    reply_eth.set_dst_addr(eth.src_addr());
    reply_eth.set_ethertype(EthernetProtocol::Ipv6);

    ipv6_repr.emit(&mut Ipv6Packet::new_unchecked(&mut reply[14..54]));
    icmp_repr.emit(
        &gateway_ipv6,
        &ipv6.src_addr(),
        &mut Icmpv6Packet::new_unchecked(&mut reply[54..]),
        &smoltcp::phy::ChecksumCapabilities::default(),
    );

    Some(GatewayIcmpReply {
        dst: IpAddr::V6(gateway_ipv6),
        protocol: Protocol::Icmpv6,
        frame: reply,
    })
}

fn icmp_repr_buffer_len_v6(data: &[u8]) -> usize {
    Icmpv6Repr::EchoReply {
        ident: 0,
        seq_no: 0,
        data,
    }
    .buffer_len()
}

/// Classify an IPv4 packet payload (after stripping the Ethernet header).
fn classify_ipv4(payload: &[u8]) -> FrameAction {
    let Ok(ipv4) = Ipv4Packet::new_checked(payload) else {
        return FrameAction::Passthrough;
    };
    if is_ipv4_udp_fragment(&ipv4) {
        return FrameAction::Ipv4UdpFragment;
    }
    classify_transport(
        ipv4.next_header(),
        ipv4.src_addr().into(),
        ipv4.dst_addr().into(),
        ipv4.payload(),
    )
}

/// Classify an IPv6 packet payload (after stripping the Ethernet header).
fn classify_ipv6(payload: &[u8]) -> FrameAction {
    let Ok(ipv6) = Ipv6Packet::new_checked(payload) else {
        return FrameAction::Passthrough;
    };
    if is_ipv6_udp_fragment(&ipv6) {
        return FrameAction::Ipv6UdpFragment;
    }
    if is_ipv6_fragment(&ipv6) {
        return FrameAction::Ipv6UnsupportedFragment;
    }
    classify_transport(
        ipv6.next_header(),
        ipv6.src_addr().into(),
        ipv6.dst_addr().into(),
        ipv6.payload(),
    )
}

/// Classify the transport-layer protocol (shared by IPv4 and IPv6).
fn classify_transport(
    protocol: IpProtocol,
    src_ip: std::net::IpAddr,
    dst_ip: std::net::IpAddr,
    transport_payload: &[u8],
) -> FrameAction {
    match protocol {
        IpProtocol::Tcp => {
            let Ok(tcp) = TcpPacket::new_checked(transport_payload) else {
                return FrameAction::Passthrough;
            };
            if tcp.syn() && !tcp.ack() {
                FrameAction::TcpSyn {
                    src: SocketAddr::new(src_ip, tcp.src_port()),
                    dst: SocketAddr::new(dst_ip, tcp.dst_port()),
                }
            } else {
                FrameAction::Passthrough
            }
        }
        IpProtocol::Udp => {
            let Ok(udp) = UdpPacket::new_checked(transport_payload) else {
                return FrameAction::Passthrough;
            };
            // The plain-DNS port (UDP/53) lives in dns::common::ports so
            // the alternative-DNS refusal logic and this dispatcher
            // share one source of truth for "which UDP ports are DNS".
            if DnsPortType::from_udp(udp.dst_port()) == DnsPortType::Dns {
                FrameAction::Dns
            } else {
                FrameAction::UdpRelay {
                    src: SocketAddr::new(src_ip, udp.src_port()),
                    dst: SocketAddr::new(dst_ip, udp.dst_port()),
                }
            }
        }
        _ => FrameAction::Passthrough, // ICMP, etc.
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, RData, RecordType};
    use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
    use microsandbox_types::{InterceptCaConfig, TlsConfig};
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{
        ArpOperation, ArpPacket, ArpRepr, EthernetRepr, Icmpv4Packet, Icmpv4Repr, Ipv4Repr,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};
    use tokio::runtime::Handle;
    use tokio::time::timeout;

    use super::super::{device::SmoltcpDevice, shared::SharedState};
    use crate::HOST_ALIAS;
    use crate::dns::Nameserver;
    use crate::engine::network::test_support::ipv6_loopback_unavailable;
    use crate::engine::tls::ca::CertAuthority;
    use crate::netstack::shared::ResolvedHostnameFamily;
    use crate::policy::{Destination, DestinationGroup, NetworkProfile, Rule};
    use crate::ports::{BoundPublishedPorts, PortPublisherHandle};
    use crate::secrets::config::SecretsConfig;
    use crate::tcp::connection::NewConnection;
    use crate::udp::relay::construct_udp_response;

    use super::*;

    const UDP_HOSTNAME: &str = "quic.example";

    struct UdpEgressFixture {
        config: PollLoopConfig,
        shared: Arc<SharedState>,
        publisher: PortPublisher,
        relay: UdpRelay,
        src: SocketAddr,
        dst: SocketAddr,
    }

    impl UdpEgressFixture {
        fn new(dst: SocketAddr, proxy: Option<ResolvedOutboundProxy>) -> Self {
            let config = PollLoopConfig {
                gateway_mac: [0x02, 0, 0, 0, 0, 1],
                guest_mac: [0x02, 0, 0, 0, 0, 2],
                gateway: GatewayIps {
                    ipv4: Some(Ipv4Addr::new(100, 96, 0, 1)),
                    ipv6: Some("fd42:6d73:62::1".parse().unwrap()),
                },
                guest_ipv4: Some(Ipv4Addr::new(100, 96, 0, 2)),
                guest_ipv6: Some("fd42:6d73:62::2".parse().unwrap()),
                mtu: 1500,
            };
            let (src_ip, family) = if dst.is_ipv4() {
                (
                    config.guest_ipv4.unwrap().into(),
                    ResolvedHostnameFamily::Ipv4,
                )
            } else {
                (
                    config.guest_ipv6.unwrap().into(),
                    ResolvedHostnameFamily::Ipv6,
                )
            };
            let shared = Arc::new(SharedState::new(4));
            shared.set_gateway_ips(config.gateway.ipv4, config.gateway.ipv6);
            assert!(shared.cache_resolved_hostname(
                UDP_HOSTNAME,
                family,
                [dst.ip()],
                Duration::from_secs(60),
            ));

            let handle = Handle::current();
            let publisher = PortPublisher::with_live_controls(
                BoundPublishedPorts::default(),
                PortPublisherHandle::default(),
                None,
                config.guest_ipv4,
                config.guest_ipv6,
                config.gateway_mac,
                config.guest_mac,
                NetworkPolicyHandle::new(NetworkPolicy::none()),
                shared.clone(),
                &handle,
            );
            let relay = UdpRelay::new(
                shared.clone(),
                config.gateway_mac,
                config.guest_mac,
                config.mtu,
                handle,
                proxy.map(Arc::new),
            );

            Self {
                config,
                shared,
                publisher,
                relay,
                src: SocketAddr::new(src_ip, 12345),
                dst,
            }
        }

        fn frame(&self, payload: &[u8]) -> Vec<u8> {
            construct_udp_response(
                self.src,
                self.dst,
                payload,
                EthernetAddress(self.config.guest_mac),
                EthernetAddress(self.config.gateway_mac),
            )
            .unwrap()
        }

        fn send(
            &mut self,
            payload: &[u8],
            policy: &NetworkPolicy,
            platform: Option<&NetworkPolicy>,
            tls: Option<&TlsState>,
            strict: bool,
        ) {
            relay_udp_frame(
                &self.frame(payload),
                self.src,
                self.dst,
                &self.config,
                policy,
                platform,
                &self.shared,
                &mut self.publisher,
                tls,
                strict,
                &mut self.relay,
            );
        }
    }

    fn udp_policy(rules: Vec<Rule>) -> NetworkPolicy {
        NetworkPolicy {
            rules,
            ..NetworkPolicy::none()
        }
    }

    async fn receive_udp(receiver: &UdpSocket) -> Vec<u8> {
        let mut buf = [0; 128];
        let len = timeout(Duration::from_secs(5), receiver.recv(&mut buf))
            .await
            .expect("expected forwarded UDP payload")
            .unwrap();
        buf[..len].to_vec()
    }

    #[tokio::test]
    async fn strict_udp_preserves_address_allows_and_platform_denies() {
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut fixture = UdpEgressFixture::new(receiver.local_addr().unwrap(), None);
        let domain = Rule::allow_egress(Destination::Domain(UDP_HOSTNAME.parse().unwrap()));
        let host_policy = udp_policy(vec![domain.clone()]);
        let tls = tls_state_without_quic_blocking();
        let address_rules = [
            (
                b"ip".as_slice(),
                Destination::Cidr("127.0.0.1/32".parse().unwrap()),
            ),
            (b"cidr", Destination::Cidr("127.0.0.0/8".parse().unwrap())),
            (b"group", Destination::Group(DestinationGroup::Loopback)),
            (b"any", Destination::Any),
        ];

        // Send through one flow so any incorrectly forwarded datagram arrives
        // before the following allowed datagram on the same relay session.
        fixture.send(b"strict hostname", &host_policy, None, None, true);
        fixture.send(
            b"strict hostname with interception",
            &host_policy,
            None,
            Some(&tls),
            true,
        );
        fixture.send(
            b"platform denied",
            &NetworkPolicy::allow_all(),
            Some(&NetworkPolicy::none()),
            None,
            true,
        );
        for (payload, destination) in &address_rules {
            let policy = udp_policy(vec![
                Rule::allow_egress(destination.clone()),
                domain.clone(),
            ]);
            fixture.send(payload, &policy, None, None, true);
        }
        fixture.send(b"default", &NetworkPolicy::allow_all(), None, None, true);
        fixture.send(b"non-strict hostname", &host_policy, None, None, false);

        for (payload, _) in address_rules {
            assert_eq!(receive_udp(&receiver).await, payload);
        }
        assert_eq!(receive_udp(&receiver).await, b"default");
        assert_eq!(receive_udp(&receiver).await, b"non-strict hostname");
    }

    #[tokio::test]
    async fn strict_udp_blocks_quic_before_socks5_with_or_without_tls_interception() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy = ResolvedOutboundProxy::Socks5 {
            address: listener.local_addr().unwrap(),
            credentials: None,
        };
        let mut fixture = UdpEgressFixture::new("203.0.113.9:443".parse().unwrap(), Some(proxy));
        let platform = NetworkPolicy::from_profiles([NetworkProfile::Public]);
        let domain = Rule::allow_egress(Destination::Domain(UDP_HOSTNAME.parse().unwrap()));
        let public = Rule::allow_egress(Destination::Group(DestinationGroup::Public));
        let policy = udp_policy(vec![domain, public]);
        let tls = tls_state_without_quic_blocking();

        fixture.send(
            b"strict without interception",
            &policy,
            Some(&platform),
            None,
            true,
        );
        fixture.send(
            b"strict with interception",
            &policy,
            Some(&platform),
            Some(&tls),
            true,
        );
        fixture.send(
            b"tenant denied",
            &NetworkPolicy::none(),
            Some(&platform),
            Some(&tls),
            false,
        );
        fixture.send(b"non-strict", &policy, Some(&platform), Some(&tls), false);

        // Complete a real UDP ASSOCIATE against the loopback proxy. The requested
        // external address is only a field in the datagram sent to this socket.
        let SocketAddr::V4(relay_addr) = receiver.local_addr().unwrap() else {
            unreachable!("receiver is IPv4");
        };
        let _control = timeout(Duration::from_secs(5), async {
            let (mut control, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            control.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            control.write_all(&[5, 0]).await.unwrap();

            let mut request = [0; 10];
            control.read_exact(&mut request).await.unwrap();
            assert_eq!(request[1], 3, "expected UDP ASSOCIATE");
            let mut reply = vec![5, 0, 0, 1];
            reply.extend_from_slice(&relay_addr.ip().octets());
            reply.extend_from_slice(&relay_addr.port().to_be_bytes());
            control.write_all(&reply).await.unwrap();
            control
        })
        .await
        .expect("expected SOCKS5 UDP association");

        let datagram = receive_udp(&receiver).await;
        assert_eq!(&datagram[..10], &[0, 0, 0, 1, 203, 0, 113, 9, 1, 187]);
        assert_eq!(&datagram[10..], b"non-strict");
    }

    #[tokio::test]
    async fn strict_udp_blocks_hostname_allowed_ipv4_and_ipv6_fragments() {
        let policy = udp_policy(vec![Rule::allow_egress(Destination::DomainSuffix(
            "example".parse().unwrap(),
        ))]);

        for loopback in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ] {
            let receiver = match UdpSocket::bind(SocketAddr::new(loopback, 0)).await {
                Ok(socket) => socket,
                Err(error) if loopback.is_ipv6() && ipv6_loopback_unavailable(&error) => {
                    eprintln!("skipping strict UDP on {loopback}: host cannot bind IPv6: {error}");
                    continue;
                }
                Err(error) => panic!("binding strict UDP receiver on {loopback}: {error}"),
            };
            let mut fixture = UdpEgressFixture::new(receiver.local_addr().unwrap(), None);
            let mut device = SmoltcpDevice::new(fixture.shared.clone(), fixture.config.mtu);
            let mut iface = create_interface(&mut device, &fixture.config);
            let mut sockets = SocketSet::new(vec![]);

            // Include ordinary IPv6 UDP in the same check as its fragment path.
            if loopback.is_ipv6() {
                fixture.send(b"strict IPv6", &policy, None, None, true);
            }
            for (strict, payload) in [(true, b"dropped!"), (false, b"allowed!")] {
                let datagram =
                    reassemble_udp_test_frame(&fixture.frame(payload), loopback.is_ipv4());
                handle_reassembled_udp_datagram(
                    datagram,
                    &mut device,
                    &mut iface,
                    smoltcp_now(),
                    &mut sockets,
                    &fixture.config,
                    &policy,
                    None,
                    &fixture.shared,
                    &mut fixture.publisher,
                    None,
                    strict,
                    &mut fixture.relay,
                );
            }

            assert_eq!(receive_udp(&receiver).await, b"allowed!", "{loopback}");
        }
    }

    /// Isolate the real poll thread in a subprocess because it has no shutdown API.
    #[test]
    fn strict_udp_poll_loop_enforces_policy_and_intercepts_fragmented_dns() {
        const CHILD_ENV: &str = "MSB_TEST_STRICT_UDP_POLL_CHILD";
        if std::env::var_os(CHILD_ENV).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "engine::netstack::poll::tests::strict_udp_poll_loop_enforces_policy_and_intercepts_fragmented_dns",
                    "--nocapture",
                ])
                .env(CHILD_ENV, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "poll-loop child failed:\n{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
            return;
        }

        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(check_strict_udp_poll_loop());
    }

    async fn check_strict_udp_poll_loop() {
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let host_dst = receiver.local_addr().unwrap();
        let config = leak_poll_config();
        let gateway = config.gateway.ipv4.unwrap();
        let guest = SocketAddr::from((config.guest_ipv4.unwrap(), 12345));
        let shared = Arc::new(SharedState::new(16));
        assert!(shared.cache_resolved_hostname(
            UDP_HOSTNAME,
            ResolvedHostnameFamily::Ipv4,
            [host_dst.ip()],
            Duration::from_secs(60),
        ));
        let policy = udp_policy(vec![
            Rule::allow_egress(Destination::Domain(UDP_HOSTNAME.parse().unwrap())),
            Rule::allow_egress(Destination::Group(DestinationGroup::Host)),
        ]);

        let frame = |dst, payload: &[u8]| {
            construct_udp_response(
                guest,
                dst,
                payload,
                EthernetAddress(config.guest_mac),
                EthernetAddress(config.gateway_mac),
            )
            .unwrap()
        };
        let mut query = Message::new(42, MessageType::Query, OpCode::Query);
        query.add_query(Query::query(
            Name::from_ascii(format!("{HOST_ALIAS}.")).unwrap(),
            RecordType::A,
        ));

        // Both destinations dial the same host socket. The literal loopback
        // address matches the cached hostname, while the gateway matches Host.
        let control = frame(SocketAddr::from((gateway, host_dst.port())), b"allowed");
        let denied = frame(host_dst, b"hostname only");
        let [denied_first, denied_last] = fragment_udp_test_frame(&denied, true);
        let dns = frame(SocketAddr::from((gateway, 53)), &query.to_bytes().unwrap());
        let [dns_first, dns_last] = fragment_udp_test_frame(&dns, true);

        let loop_shared = shared.clone();
        let handle = Handle::current();
        std::thread::spawn(move || {
            smoltcp_poll_loop(
                loop_shared,
                config,
                policy,
                None,
                DnsConfig {
                    // Initialize with a loopback upstream so the synthetic
                    // host alias response never depends on host DNS settings.
                    nameservers: vec![Nameserver::Addr(host_dst)],
                    ..DnsConfig::default()
                },
                None,
                BoundPublishedPorts::default(),
                true,
                None,
                None,
                None,
                handle,
                SecretsHandle::new(Default::default()),
                None,
            );
        });
        for frame in [
            denied,
            denied_first,
            denied_last,
            control,
            dns_first,
            dns_last,
        ] {
            shared.tx_ring.push(frame).unwrap();
        }
        shared.tx_wake.wake();

        assert_eq!(receive_udp(&receiver).await, b"allowed");
        let response_frame = timeout(Duration::from_secs(5), async {
            loop {
                if let Some(frame) = shared.rx_ring.pop() {
                    break frame;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("expected a response to fragmented DNS");
        let eth = EthernetFrame::new_checked(&response_frame).unwrap();
        assert_eq!(eth.ethertype(), EthernetProtocol::Ipv4);
        let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
        assert_eq!(ip.next_header(), IpProtocol::Udp);
        assert_eq!(ip.src_addr(), gateway);
        assert_eq!(ip.dst_addr(), guest.ip());
        let udp = UdpPacket::new_checked(ip.payload()).unwrap();
        assert_eq!(udp.src_port(), 53);
        assert_eq!(udp.dst_port(), guest.port());

        let response = Message::from_bytes(udp.payload()).unwrap();
        assert_eq!(response.metadata.id, query.metadata.id);
        assert_eq!(response.metadata.message_type, MessageType::Response);
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert_eq!(response.queries, query.queries);
        assert_eq!(response.answers[0].data, RData::A(A(gateway)));

        // A wrongly allowed datagram can arrive after the control because the
        // relay uses separate sessions for the literal and gateway destinations.
        let mut unexpected = [0; 128];
        assert!(
            timeout(Duration::from_millis(250), receiver.recv(&mut unexpected))
                .await
                .is_err(),
            "strict mode forwarded a hostname-only datagram",
        );
    }

    fn reassemble_udp_test_frame(frame: &[u8], ipv4: bool) -> ReassembledUdpDatagram {
        let [first, last] = fragment_udp_test_frame(frame, ipv4);
        if ipv4 {
            let mut reassembler = Ipv4UdpFragmentReassembler::new();
            assert!(reassembler.push(&first).is_none());
            reassembler.push(&last).unwrap()
        } else {
            let mut reassembler = Ipv6UdpFragmentReassembler::new();
            assert!(reassembler.push(&first).is_none());
            reassembler.push(&last).unwrap()
        }
    }

    /// Put the UDP header in the first IP fragment and the payload in the second.
    fn fragment_udp_test_frame(frame: &[u8], ipv4: bool) -> [Vec<u8>; 2] {
        const ETHERNET_LEN: usize = 14;
        const UDP_HEADER_LEN: usize = 8;

        if ipv4 {
            let (headers, udp) = frame.split_at(ETHERNET_LEN + 20);
            let make_fragment = |offset, more, data: &[u8]| {
                let mut fragment = [headers, data].concat();
                let mut ip = Ipv4Packet::new_unchecked(&mut fragment[ETHERNET_LEN..]);
                ip.set_total_len((20 + data.len()) as u16);
                ip.clear_flags();
                ip.set_more_frags(more);
                ip.set_frag_offset(offset);
                ip.fill_checksum();
                fragment
            };
            [
                make_fragment(0, true, &udp[..UDP_HEADER_LEN]),
                make_fragment(8, false, &udp[UDP_HEADER_LEN..]),
            ]
        } else {
            let (headers, udp) = frame.split_at(ETHERNET_LEN + 40);
            let make_fragment = |offset_and_more, data: &[u8]| {
                let fragment_header = [IpProtocol::Udp.into(), 0, 0, offset_and_more, 0, 0, 0, 1];
                let mut fragment = [headers, &fragment_header, data].concat();
                let mut ip = Ipv6Packet::new_unchecked(&mut fragment[ETHERNET_LEN..]);
                ip.set_next_header(IpProtocol::Ipv6Frag);
                ip.set_payload_len((fragment_header.len() + data.len()) as u16);
                fragment
            };
            [
                make_fragment(1, &udp[..UDP_HEADER_LEN]),
                make_fragment(8, &udp[UDP_HEADER_LEN..]),
            ]
        }
    }

    fn tls_state_without_quic_blocking() -> TlsState {
        static NEXT_DIR_ID: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir_id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "msb-udp-ca-{}-{timestamp}-{dir_id}",
            std::process::id()
        ));
        std::fs::create_dir(&directory).unwrap();
        let cert_path = directory.join("ca.crt");
        let key_path = directory.join("ca.key");
        let ca = CertAuthority::generate();
        std::fs::write(&cert_path, ca.cert_pem()).unwrap();
        std::fs::write(&key_path, ca.key_pem()).unwrap();
        let config = TlsConfig {
            enabled: true,
            verify_upstream: false,
            block_quic_on_intercept: false,
            intercept_ca: InterceptCaConfig {
                cert_path: Some(cert_path),
                key_path: Some(key_path),
            },
            ..TlsConfig::default()
        };

        let state = TlsState::new(config, SecretsHandle::new(SecretsConfig::default()));
        std::fs::remove_dir_all(directory).unwrap();
        state.unwrap()
    }

    /// Build a minimal Ethernet + IPv4 + TCP SYN frame.
    fn build_tcp_syn_frame(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
    ) -> Vec<u8> {
        let mut frame = vec![0u8; 14 + 20 + 20]; // eth + ipv4 + tcp

        // Ethernet header.
        frame[12] = 0x08; // EtherType: IPv4
        frame[13] = 0x00;

        // IPv4 header.
        let ip = &mut frame[14..34];
        ip[0] = 0x45; // Version + IHL
        let total_len = 40u16; // 20 (IP) + 20 (TCP)
        ip[2..4].copy_from_slice(&total_len.to_be_bytes());
        ip[6] = 0x40; // Don't Fragment
        ip[8] = 64; // TTL
        ip[9] = 6; // Protocol: TCP
        ip[12..16].copy_from_slice(&src_ip);
        ip[16..20].copy_from_slice(&dst_ip);

        // TCP header.
        let tcp = &mut frame[34..54];
        tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        tcp[12] = 0x50; // Data offset: 5 words
        tcp[13] = 0x02; // SYN flag

        frame
    }

    /// Build a minimal Ethernet + IPv4 + UDP frame.
    fn build_udp_frame(src_ip: [u8; 4], dst_ip: [u8; 4], src_port: u16, dst_port: u16) -> Vec<u8> {
        let mut frame = vec![0u8; 14 + 20 + 8]; // eth + ipv4 + udp

        // Ethernet header.
        frame[12] = 0x08;
        frame[13] = 0x00;

        // IPv4 header.
        let ip = &mut frame[14..34];
        ip[0] = 0x45;
        let total_len = 28u16; // 20 (IP) + 8 (UDP)
        ip[2..4].copy_from_slice(&total_len.to_be_bytes());
        ip[8] = 64;
        ip[9] = 17; // Protocol: UDP
        ip[12..16].copy_from_slice(&src_ip);
        ip[16..20].copy_from_slice(&dst_ip);

        // UDP header.
        let udp = &mut frame[34..42];
        udp[0..2].copy_from_slice(&src_port.to_be_bytes());
        udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        let udp_len = 8u16;
        udp[4..6].copy_from_slice(&udp_len.to_be_bytes());

        frame
    }

    /// Build a minimal Ethernet + IPv4 + ICMP echo request frame.
    fn build_icmpv4_echo_frame(
        src_mac: [u8; 6],
        dst_mac: [u8; 6],
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        ident: u16,
        seq_no: u16,
        data: &[u8],
    ) -> Vec<u8> {
        let ipv4_repr = Ipv4Repr {
            src_addr: Ipv4Addr::from(src_ip),
            dst_addr: Ipv4Addr::from(dst_ip),
            next_header: IpProtocol::Icmp,
            payload_len: 8 + data.len(),
            hop_limit: 64,
        };
        let icmp_repr = Icmpv4Repr::EchoRequest {
            ident,
            seq_no,
            data,
        };
        let frame_len = 14 + ipv4_repr.buffer_len() + icmp_repr.buffer_len();
        let mut frame = vec![0u8; frame_len];

        let mut eth_frame = EthernetFrame::new_unchecked(&mut frame);
        EthernetRepr {
            src_addr: EthernetAddress(src_mac),
            dst_addr: EthernetAddress(dst_mac),
            ethertype: EthernetProtocol::Ipv4,
        }
        .emit(&mut eth_frame);

        ipv4_repr.emit(
            &mut Ipv4Packet::new_unchecked(&mut frame[14..34]),
            &ChecksumCapabilities::default(),
        );
        icmp_repr.emit(
            &mut Icmpv4Packet::new_unchecked(&mut frame[34..]),
            &ChecksumCapabilities::default(),
        );

        frame
    }

    /// Build a minimal Ethernet + ARP request frame.
    fn build_arp_request_frame(src_mac: [u8; 6], src_ip: [u8; 4], target_ip: [u8; 4]) -> Vec<u8> {
        let mut frame = vec![0u8; 14 + 28];

        let mut eth_frame = EthernetFrame::new_unchecked(&mut frame);
        EthernetRepr {
            src_addr: EthernetAddress(src_mac),
            dst_addr: EthernetAddress([0xff; 6]),
            ethertype: EthernetProtocol::Arp,
        }
        .emit(&mut eth_frame);

        ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Request,
            source_hardware_addr: EthernetAddress(src_mac),
            source_protocol_addr: Ipv4Addr::from(src_ip),
            target_hardware_addr: EthernetAddress([0x00; 6]),
            target_protocol_addr: Ipv4Addr::from(target_ip),
        }
        .emit(&mut ArpPacket::new_unchecked(&mut frame[14..]));

        frame
    }

    #[test]
    fn poll_sleep_honors_cleanup_and_earlier_transport_deadlines() {
        use std::time::Duration;

        let second = Duration::from_secs(1);
        assert_eq!(poll_timeout_ms(None, None, None, second), 1000);
        assert_eq!(poll_timeout_ms(Some(second * 60), None, None, second), 1000);
        for index in 0..3 {
            let mut timers = [None; 3];
            timers[index] = Some(Duration::from_millis(25));
            assert_eq!(poll_timeout_ms(timers[0], timers[1], timers[2], second), 25);
            assert_eq!(
                poll_timeout_ms(timers[0], timers[1], timers[2], Duration::ZERO),
                0
            );
        }
        assert_eq!(poll_timeout_ms(Some(Duration::ZERO), None, None, second), 0);
        assert_eq!(
            poll_timeout_ms(None, None, None, Duration::from_nanos(1)),
            1
        );
        assert_eq!(poll_timeout_ms(None, None, None, Duration::MAX), i32::MAX);
    }

    #[test]
    fn classify_tcp_syn() {
        let frame = build_tcp_syn_frame([10, 0, 0, 2], [93, 184, 216, 34], 54321, 443);
        match classify_frame(&frame) {
            FrameAction::TcpSyn { src, dst } => {
                assert_eq!(
                    src,
                    SocketAddr::new(Ipv4Addr::new(10, 0, 0, 2).into(), 54321)
                );
                assert_eq!(
                    dst,
                    SocketAddr::new(Ipv4Addr::new(93, 184, 216, 34).into(), 443)
                );
            }
            _ => panic!("expected TcpSyn"),
        }
    }

    #[test]
    fn classify_tcp_ack_is_passthrough() {
        let mut frame = build_tcp_syn_frame([10, 0, 0, 2], [93, 184, 216, 34], 54321, 443);
        // Change flags to ACK only (not SYN).
        frame[34 + 13] = 0x10; // ACK flag
        assert!(matches!(classify_frame(&frame), FrameAction::Passthrough));
    }

    #[test]
    fn classify_udp_dns() {
        let frame = build_udp_frame([10, 0, 0, 2], [10, 0, 0, 1], 12345, 53);
        assert!(matches!(classify_frame(&frame), FrameAction::Dns));
    }

    #[test]
    fn classify_udp_non_dns() {
        let frame = build_udp_frame([10, 0, 0, 2], [8, 8, 8, 8], 12345, 443);
        match classify_frame(&frame) {
            FrameAction::UdpRelay { src, dst } => {
                assert_eq!(src.port(), 12345);
                assert_eq!(dst.port(), 443);
            }
            _ => panic!("expected UdpRelay"),
        }
    }

    #[test]
    fn classify_ipv4_udp_fragment() {
        let mut frame = build_udp_frame([10, 0, 0, 2], [8, 8, 8, 8], 12345, 443);
        frame[14 + 6] = 0x20; // More Fragments flag.
        assert!(matches!(
            classify_frame(&frame),
            FrameAction::Ipv4UdpFragment
        ));
    }

    #[test]
    fn classify_ipv6_udp_fragment() {
        let mut frame = vec![0u8; 14 + 40 + 8];

        frame[12] = 0x86;
        frame[13] = 0xdd;

        let ip = &mut frame[14..54];
        ip[0] = 0x60;
        ip[4..6].copy_from_slice(&8u16.to_be_bytes());
        ip[6] = u8::from(IpProtocol::Ipv6Frag);
        ip[7] = 64;
        ip[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        ip[24..40].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());

        let fragment = &mut frame[54..62];
        fragment[0] = u8::from(IpProtocol::Udp);
        fragment[3] = 1; // More Fragments flag.

        assert!(matches!(
            classify_frame(&frame),
            FrameAction::Ipv6UdpFragment
        ));
    }

    #[test]
    fn classify_ipv6_non_udp_fragment_is_unsupported() {
        let mut frame = vec![0u8; 14 + 40 + 8];

        frame[12] = 0x86;
        frame[13] = 0xdd;

        let ip = &mut frame[14..54];
        ip[0] = 0x60;
        ip[4..6].copy_from_slice(&8u16.to_be_bytes());
        ip[6] = u8::from(IpProtocol::Ipv6Frag);
        ip[7] = 64;
        ip[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        ip[24..40].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());

        let fragment = &mut frame[54..62];
        fragment[0] = u8::from(IpProtocol::Tcp);
        fragment[3] = 1; // More Fragments flag.

        assert!(matches!(
            classify_frame(&frame),
            FrameAction::Ipv6UnsupportedFragment
        ));
    }

    #[test]
    fn classify_arp_is_passthrough() {
        let mut frame = vec![0u8; 42]; // ARP frame
        frame[12] = 0x08;
        frame[13] = 0x06; // EtherType: ARP
        assert!(matches!(classify_frame(&frame), FrameAction::Passthrough));
    }

    #[test]
    fn classify_garbage_is_passthrough() {
        assert!(matches!(classify_frame(&[]), FrameAction::Passthrough));
        assert!(matches!(classify_frame(&[0; 5]), FrameAction::Passthrough));
    }

    #[test]
    fn gateway_replies_to_icmp_echo_requests() {
        fn drive_one_frame(
            device: &mut SmoltcpDevice,
            iface: &mut Interface,
            sockets: &mut SocketSet<'_>,
            shared: &Arc<SharedState>,
            poll_config: &PollLoopConfig,
            now: Instant,
        ) {
            let frame = device.stage_next_frame().expect("expected staged frame");
            if handle_gateway_icmp_echo(
                frame,
                poll_config,
                shared,
                &NetworkPolicy::allow_all(),
                None,
            ) {
                device.drop_staged_frame();
                return;
            }
            let _ = iface.poll_ingress_single(now, device, sockets);
            let _ = iface.poll_egress(now, device, sockets);
        }

        let shared = Arc::new(SharedState::new(4));
        let poll_config = PollLoopConfig {
            gateway_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            guest_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
            gateway: GatewayIps {
                ipv4: Some(Ipv4Addr::new(100, 96, 0, 1)),
                ipv6: Some(Ipv6Addr::LOCALHOST),
            },
            guest_ipv4: Some(Ipv4Addr::new(100, 96, 0, 2)),
            guest_ipv6: None,
            mtu: 1500,
        };
        let guest_ipv4 = poll_config.guest_ipv4.unwrap();
        let gateway_ipv4 = poll_config.gateway.ipv4.unwrap();
        let mut device = SmoltcpDevice::new(shared.clone(), poll_config.mtu);
        let mut iface = create_interface(&mut device, &poll_config);
        let mut sockets = SocketSet::new(vec![]);
        let now = smoltcp_now();

        // Mirror the real guest flow: resolve the gateway MAC before sending
        // the ICMP echo request.
        shared
            .tx_ring
            .push(build_arp_request_frame(
                poll_config.guest_mac,
                guest_ipv4.octets(),
                gateway_ipv4.octets(),
            ))
            .unwrap();
        shared
            .tx_ring
            .push(build_icmpv4_echo_frame(
                poll_config.guest_mac,
                poll_config.gateway_mac,
                guest_ipv4.octets(),
                gateway_ipv4.octets(),
                0x1234,
                0xABCD,
                b"ping",
            ))
            .unwrap();

        drive_one_frame(
            &mut device,
            &mut iface,
            &mut sockets,
            &shared,
            &poll_config,
            now,
        );
        let _ = shared.rx_ring.pop().expect("expected ARP reply");

        drive_one_frame(
            &mut device,
            &mut iface,
            &mut sockets,
            &shared,
            &poll_config,
            now,
        );

        let reply = shared.rx_ring.pop().expect("expected ICMP echo reply");
        let eth = EthernetFrame::new_checked(&reply).expect("valid ethernet frame");
        assert_eq!(eth.src_addr(), EthernetAddress(poll_config.gateway_mac));
        assert_eq!(eth.dst_addr(), EthernetAddress(poll_config.guest_mac));
        assert_eq!(eth.ethertype(), EthernetProtocol::Ipv4);

        let ipv4 = Ipv4Packet::new_checked(eth.payload()).expect("valid IPv4 packet");
        assert_eq!(ipv4.src_addr(), gateway_ipv4);
        assert_eq!(ipv4.dst_addr(), guest_ipv4);
        assert_eq!(ipv4.next_header(), IpProtocol::Icmp);

        let icmp = Icmpv4Packet::new_checked(ipv4.payload()).expect("valid ICMP packet");
        let icmp_repr = Icmpv4Repr::parse(&icmp, &ChecksumCapabilities::default())
            .expect("valid ICMP echo reply");
        assert_eq!(
            icmp_repr,
            Icmpv4Repr::EchoReply {
                ident: 0x1234,
                seq_no: 0xABCD,
                data: b"ping",
            }
        );
    }

    #[test]
    fn gateway_icmp_echo_respects_deny_policy() {
        let shared = SharedState::new(4);
        let poll_config = PollLoopConfig {
            gateway_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            guest_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
            gateway: GatewayIps {
                ipv4: Some(Ipv4Addr::new(100, 96, 0, 1)),
                ipv6: None,
            },
            guest_ipv4: Some(Ipv4Addr::new(100, 96, 0, 2)),
            guest_ipv6: None,
            mtu: 1500,
        };
        let policy = NetworkPolicy::builder().default_deny().build().unwrap();
        let frame = build_icmpv4_echo_frame(
            poll_config.guest_mac,
            poll_config.gateway_mac,
            poll_config.guest_ipv4.unwrap().octets(),
            poll_config.gateway.ipv4.unwrap().octets(),
            0x1234,
            0xABCD,
            b"ping",
        );

        assert!(handle_gateway_icmp_echo(
            &frame,
            &poll_config,
            &shared,
            &policy,
            None,
        ));
        assert!(
            shared.rx_ring.pop().is_none(),
            "denied gateway ICMP should not queue a reply"
        );
    }

    /// ICMP has no admitted flow to pin a snapshot to, so each echo request
    /// is answered — or dropped — according to the policy in force when it
    /// arrives.
    #[test]
    fn gateway_icmp_echo_follows_a_live_policy_swap() {
        let shared = SharedState::new(4);
        let gateway = Ipv4Addr::new(100, 96, 0, 1);
        let guest = Ipv4Addr::new(100, 96, 0, 2);
        shared.set_gateway_ips(Some(gateway), None);
        let poll_config = PollLoopConfig {
            gateway_mac: [0x02, 0, 0, 0, 0, 1],
            guest_mac: [0x02, 0, 0, 0, 0, 2],
            gateway: GatewayIps {
                ipv4: Some(gateway),
                ipv6: None,
            },
            guest_ipv4: Some(guest),
            guest_ipv6: None,
            mtu: 1500,
        };
        let frame = build_icmpv4_echo_frame(
            poll_config.guest_mac,
            poll_config.gateway_mac,
            guest.octets(),
            gateway.octets(),
            0x1234,
            0xABCD,
            b"ping",
        );
        let policy = NetworkPolicyHandle::new(NetworkPolicy::allow_all());

        assert!(handle_gateway_icmp_echo(
            &frame,
            &poll_config,
            &shared,
            &policy.load(),
            None
        ));
        assert!(
            shared.rx_ring.pop().is_some(),
            "allowed gateway ICMP should queue a reply"
        );

        policy.replace(NetworkPolicy::none());

        assert!(handle_gateway_icmp_echo(
            &frame,
            &poll_config,
            &shared,
            &policy.load(),
            None
        ));
        assert!(
            shared.rx_ring.pop().is_none(),
            "the next echo request must honor the updated policy"
        );
    }

    #[test]
    fn platform_public_floor_consumes_gateway_echo_without_replying() {
        let shared = SharedState::new(4);
        let gateway = Ipv4Addr::new(100, 96, 0, 1);
        let guest = Ipv4Addr::new(100, 96, 0, 2);
        shared.set_gateway_ips(Some(gateway), None);
        let config = PollLoopConfig {
            gateway_mac: [0x02, 0, 0, 0, 0, 1],
            guest_mac: [0x02, 0, 0, 0, 0, 2],
            gateway: GatewayIps {
                ipv4: Some(gateway),
                ipv6: None,
            },
            guest_ipv4: Some(guest),
            guest_ipv6: None,
            mtu: 1500,
        };
        let frame = build_icmpv4_echo_frame(
            config.guest_mac,
            config.gateway_mac,
            guest.octets(),
            gateway.octets(),
            1,
            1,
            b"ping",
        );
        let platform = NetworkPolicy::from_profiles([crate::policy::NetworkProfile::Public]);

        assert!(handle_gateway_icmp_echo(
            &frame,
            &config,
            &shared,
            &NetworkPolicy::allow_all(),
            Some(&platform),
        ));
        assert!(shared.rx_ring.pop().is_none());
    }

    fn test_gateway() -> GatewayIps {
        GatewayIps {
            ipv4: Some(Ipv4Addr::new(100, 96, 0, 1)),
            ipv6: Some("fd42:6d73:62::1".parse().unwrap()),
        }
    }

    #[test]
    fn resolve_tcp_host_target_ipv4_can_fall_back_to_ipv6() {
        let gw = test_gateway();
        let dst = SocketAddr::new(IpAddr::V4(gw.ipv4.unwrap()), 8080);

        assert_eq!(
            resolve_tcp_host_target(dst, gw),
            UpstreamTcpTarget::with_fallback(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8080),
            )
        );
    }

    #[test]
    fn resolve_tcp_host_target_ipv6_can_fall_back_to_ipv4() {
        let gw = test_gateway();
        let dst = SocketAddr::new(IpAddr::V6(gw.ipv6.unwrap()), 8080);

        assert_eq!(
            resolve_tcp_host_target(dst, gw),
            UpstreamTcpTarget::with_fallback(
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8080),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
            )
        );
    }

    #[test]
    fn resolve_tcp_host_target_external_has_no_fallback() {
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 443);

        assert_eq!(
            resolve_tcp_host_target(dst, test_gateway()),
            UpstreamTcpTarget::direct(dst)
        );
    }

    #[test]
    fn resolve_host_dst_matches_ipv4() {
        let gw = test_gateway();
        let dst = SocketAddr::new(IpAddr::V4(gw.ipv4.unwrap()), 8080);
        assert_eq!(
            resolve_host_dst(dst, gw),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080)
        );
    }

    #[test]
    fn resolve_host_dst_matches_ipv6() {
        let gw = test_gateway();
        let dst = SocketAddr::new(IpAddr::V6(gw.ipv6.unwrap()), 8080);
        assert_eq!(
            resolve_host_dst(dst, gw),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8080)
        );
    }

    #[test]
    fn resolve_host_dst_passes_through_when_family_absent() {
        let gw = GatewayIps {
            ipv4: None,
            ipv6: Some("fd42:6d73:62::1".parse().unwrap()),
        };
        // IPv4 dst with no IPv4 gateway must not be rewritten to loopback.
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 96, 0, 1)), 8080);
        assert_eq!(resolve_host_dst(dst, gw), dst);
    }

    #[test]
    fn resolve_host_dst_passes_through_non_gateway() {
        let gw = test_gateway();
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 443);
        assert_eq!(resolve_host_dst(dst, gw), dst);
    }

    #[test]
    fn outbound_proxy_is_skipped_for_host_destination() {
        let gw = test_gateway();
        let guest_dst = SocketAddr::new(IpAddr::V4(gw.ipv4.unwrap()), 8080);
        let connect_target = resolve_tcp_host_target(guest_dst, gw);
        let proxy = Some(Arc::new(ResolvedOutboundProxy::Socks5 {
            address: "192.0.2.1:1080".parse().unwrap(),
            credentials: None,
        }));

        assert!(
            ResolvedOutboundProxy::select_for_destination(
                &proxy,
                guest_dst,
                connect_target.primary(),
            )
            .is_none()
        );
    }

    #[test]
    fn outbound_proxy_is_preserved_for_external_destination() {
        let gw = test_gateway();
        let guest_dst = "198.51.100.10:443".parse().unwrap();
        let connect_target = resolve_tcp_host_target(guest_dst, gw);
        let proxy = Some(Arc::new(ResolvedOutboundProxy::Socks5 {
            address: "192.0.2.1:1080".parse().unwrap(),
            credentials: None,
        }));

        assert!(
            ResolvedOutboundProxy::select_for_destination(
                &proxy,
                guest_dst,
                connect_target.primary(),
            )
            .is_some()
        );
    }

    #[test]
    fn external_icmp_echo_requests_are_not_answered_locally() {
        fn drive_one_frame(
            device: &mut SmoltcpDevice,
            iface: &mut Interface,
            sockets: &mut SocketSet<'_>,
            shared: &Arc<SharedState>,
            poll_config: &PollLoopConfig,
            now: Instant,
        ) {
            let frame = device.stage_next_frame().expect("expected staged frame");
            if handle_gateway_icmp_echo(
                frame,
                poll_config,
                shared,
                &NetworkPolicy::allow_all(),
                None,
            ) {
                device.drop_staged_frame();
                return;
            }
            let _ = iface.poll_ingress_single(now, device, sockets);
            let _ = iface.poll_egress(now, device, sockets);
        }

        let shared = Arc::new(SharedState::new(4));
        let poll_config = PollLoopConfig {
            gateway_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            guest_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
            gateway: GatewayIps {
                ipv4: Some(Ipv4Addr::new(100, 96, 0, 1)),
                ipv6: Some(Ipv6Addr::LOCALHOST),
            },
            guest_ipv4: Some(Ipv4Addr::new(100, 96, 0, 2)),
            guest_ipv6: None,
            mtu: 1500,
        };
        let guest_ipv4 = poll_config.guest_ipv4.unwrap();
        let gateway_ipv4 = poll_config.gateway.ipv4.unwrap();
        let mut device = SmoltcpDevice::new(shared.clone(), poll_config.mtu);
        let mut iface = create_interface(&mut device, &poll_config);
        let mut sockets = SocketSet::new(vec![]);
        let now = smoltcp_now();

        shared
            .tx_ring
            .push(build_arp_request_frame(
                poll_config.guest_mac,
                guest_ipv4.octets(),
                gateway_ipv4.octets(),
            ))
            .unwrap();
        shared
            .tx_ring
            .push(build_icmpv4_echo_frame(
                poll_config.guest_mac,
                poll_config.gateway_mac,
                guest_ipv4.octets(),
                [142, 251, 216, 46],
                0x1234,
                0xABCD,
                b"ping",
            ))
            .unwrap();

        drive_one_frame(
            &mut device,
            &mut iface,
            &mut sockets,
            &shared,
            &poll_config,
            now,
        );
        let _ = shared.rx_ring.pop().expect("expected ARP reply");

        drive_one_frame(
            &mut device,
            &mut iface,
            &mut sockets,
            &shared,
            &poll_config,
            now,
        );
        assert!(
            shared.rx_ring.pop().is_none(),
            "external ICMP should not be answered locally"
        );
    }

    // ─────────────────────────────────────────────────────────────────────
    // Guest-initiated TCP teardown.
    //
    // These tests drive the real `TcpConnectionTracker` + smoltcp interface
    // through a full TCP handshake and then a guest-initiated teardown,
    // asserting the observable the proxy task sees on its channel:
    //   - guest FIN => half-close propagated (channel EOF), server → guest
    //     stays open, and the slot is reclaimed once the proxy task exits
    //   - guest RST => immediate clean teardown
    // Regression tests for the CLOSE_WAIT orphan leak: without close
    // propagation, a guest FIN left the socket in CLOSE_WAIT forever, the
    // proxy task blocked on `from_smoltcp.recv()`, the upstream socket
    // open, and the connection-table slot consumed until the table filled.
    // ─────────────────────────────────────────────────────────────────────

    use smoltcp::socket::tcp;
    use smoltcp::wire::{TcpControl, TcpPacket, TcpRepr, TcpSeqNumber};

    const GUEST_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
    const GATEWAY_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    const GUEST_IP: [u8; 4] = [100, 96, 0, 2];
    const GATEWAY_IP: [u8; 4] = [100, 96, 0, 1];
    // Off-subnet external destination reached via the default route.
    const SERVER_IP: [u8; 4] = [93, 184, 216, 34];

    fn leak_poll_config() -> PollLoopConfig {
        PollLoopConfig {
            gateway_mac: GATEWAY_MAC,
            guest_mac: GUEST_MAC,
            gateway: GatewayIps {
                ipv4: Some(Ipv4Addr::from(GATEWAY_IP)),
                ipv6: None,
            },
            guest_ipv4: Some(Ipv4Addr::from(GUEST_IP)),
            guest_ipv6: None,
            mtu: 1500,
        }
    }

    /// Build an Ethernet+IPv4+TCP frame from the guest with correct checksums.
    #[allow(clippy::too_many_arguments)]
    fn build_tcp_frame(
        src_port: u16,
        dst_port: u16,
        control: TcpControl,
        seq: i32,
        ack: Option<i32>,
        payload: &[u8],
    ) -> Vec<u8> {
        let src_ip = Ipv4Addr::from(GUEST_IP);
        let dst_ip = Ipv4Addr::from(SERVER_IP);

        let tcp_repr = TcpRepr {
            src_port,
            dst_port,
            control,
            seq_number: TcpSeqNumber(seq),
            ack_number: ack.map(TcpSeqNumber),
            window_len: 65535,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload,
        };
        let ipv4_repr = Ipv4Repr {
            src_addr: src_ip,
            dst_addr: dst_ip,
            next_header: IpProtocol::Tcp,
            payload_len: tcp_repr.buffer_len(),
            hop_limit: 64,
        };

        let frame_len = 14 + ipv4_repr.buffer_len() + tcp_repr.buffer_len();
        let mut frame = vec![0u8; frame_len];

        let mut eth = EthernetFrame::new_unchecked(&mut frame);
        EthernetRepr {
            src_addr: EthernetAddress(GUEST_MAC),
            dst_addr: EthernetAddress(GATEWAY_MAC),
            ethertype: EthernetProtocol::Ipv4,
        }
        .emit(&mut eth);

        let ip_end = 14 + ipv4_repr.buffer_len();
        ipv4_repr.emit(
            &mut Ipv4Packet::new_unchecked(&mut frame[14..ip_end]),
            &ChecksumCapabilities::default(),
        );
        tcp_repr.emit(
            &mut TcpPacket::new_unchecked(&mut frame[ip_end..]),
            &IpAddress::Ipv4(src_ip),
            &IpAddress::Ipv4(dst_ip),
            &ChecksumCapabilities::default(),
        );

        frame
    }

    /// An abandoned handshake must not donate its host stream to a retry.
    #[test]
    fn reset_before_guest_ack_requires_a_fresh_host_connection() {
        const CHILD_ENV: &str = "MSB_TEST_RESET_PRECONNECTED_HANDSHAKE";
        if std::env::var_os(CHILD_ENV).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "engine::netstack::poll::tests::reset_before_guest_ack_requires_a_fresh_host_connection",
                    "--nocapture",
                ])
                .env(CHILD_ENV, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            // Cover both reuse of the old four-tuple and a new ephemeral port.
            for retry_port in [40000, 40001] {
                tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    check_reset_before_guest_ack(retry_port),
                )
                .await
                .expect("reset/retry regression timed out");
            }
        });
    }

    async fn check_reset_before_guest_ack(retry_port: u16) {
        use std::time::Duration;
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let shared = Arc::new(SharedState::new(256));
        let loop_shared = shared.clone();
        let handle = tokio::runtime::Handle::current();
        std::thread::spawn(move || {
            run_poll_loop(
                loop_shared,
                leak_poll_config(),
                NetworkPolicyHandle::new(NetworkPolicy::allow_all()),
                PortPublisherHandle::default(),
                None,
                DnsConfig::default(),
                Default::default(),
                BoundPublishedPorts::default(),
                tokio::sync::watch::channel(Arc::new(Default::default())).1,
                handle,
                SecretsHandle::new(Default::default()),
            );
        });
        let send = |guest_port, control, seq, ack, payload: &[u8]| {
            let mut frame = build_tcp_frame(guest_port, port, control, seq, ack, payload);
            let guest = IpAddress::Ipv4(Ipv4Addr::from(GUEST_IP));
            let gateway = IpAddress::Ipv4(Ipv4Addr::from(GATEWAY_IP));
            let mut ip = Ipv4Packet::new_unchecked(&mut frame[14..34]);
            ip.set_dst_addr(Ipv4Addr::from(GATEWAY_IP));
            ip.fill_checksum();
            TcpPacket::new_unchecked(&mut frame[34..]).fill_checksum(&guest, &gateway);
            shared.tx_ring.push(frame).unwrap();
        };
        shared
            .tx_ring
            .push(build_arp_request_frame(GUEST_MAC, GUEST_IP, GATEWAY_IP))
            .unwrap();
        send(40000, TcpControl::Syn, 1000, None, &[]);
        shared.tx_wake.wake();
        let (mut abandoned, _) = listener.accept().await.unwrap();
        let first_isn = loop {
            if let Some((seq, ack, syn, _, rst)) = last_tcp_reply(&shared) {
                assert!(!rst);
                if syn {
                    assert_eq!(ack, 1001);
                    break seq;
                }
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        };
        // Queue both packets before waking the loop: a fix must work even
        // when reset and retry are processed in a single ingress batch.
        send(
            40000,
            TcpControl::Rst,
            1001,
            Some(first_isn.wrapping_add(1)),
            &[],
        );
        send(retry_port, TcpControl::Syn, 2000, None, &[]);
        shared.tx_wake.wake();
        let retry_isn = loop {
            if let Some((seq, ack, syn, _, rst)) = last_tcp_reply(&shared) {
                assert!(!rst, "retry was unexpectedly reset");
                if syn && ack == 2001 {
                    break seq;
                }
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        };
        send(
            retry_port,
            TcpControl::None,
            2001,
            Some(retry_isn.wrapping_add(1)),
            b"fresh",
        );
        shared.tx_wake.wake();
        let (mut fresh, _) = tokio::time::timeout(Duration::from_secs(1), listener.accept())
            .await
            .expect("retry reused the abandoned host stream instead of opening a fresh connection")
            .unwrap();
        let mut request = [0; 5];
        fresh.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"fresh");
        assert_eq!(
            abandoned.read(&mut request).await.unwrap(),
            0,
            "abandoned host socket must close without receiving retry data"
        );
    }

    /// Run the real OS-thread loop in a subprocess because it has no shutdown API.
    #[test]
    fn stalled_drain_wakes_poll_loop_without_network_events() {
        const CHILD_ENV: &str = "MSB_TEST_STALLED_DRAIN_WAKE_CHILD";
        if std::env::var_os(CHILD_ENV).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "engine::netstack::poll::tests::stalled_drain_wakes_poll_loop_without_network_events",
                    "--nocapture",
                ])
                .env(CHILD_ENV, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "poll-loop child failed:\n{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
            return;
        }

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        assert_eq!(
            crate::engine::tcp::deferred_close::DRAIN_IDLE_TIMEOUT,
            std::time::Duration::from_secs(30)
        );
        // Bound the idle drain deadline in this isolated subprocess so the test
        // exercises the exact wakeup mechanism without waiting 40 real seconds.
        let drain_timeout = std::time::Duration::from_millis(350);
        crate::engine::tcp::deferred_close::set_test_drain_idle_timeout(drain_timeout);
        runtime.block_on(async {
            tokio::time::timeout(std::time::Duration::from_secs(15), async {
                check_stalled_drain_wakeup(drain_timeout).await;
            })
            .await
            .expect("poll-loop regression timed out");
        });
    }

    async fn check_stalled_drain_wakeup(drain_timeout: std::time::Duration) {
        use std::time::Duration;

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (sent_tx, sent_rx) = tokio::sync::oneshot::channel();
        let host = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 6];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"hello\n");
            stream.write_all(&vec![b'x'; 131072]).await.unwrap();
            sent_tx.send(()).unwrap();

            // Let zero-window retransmission backoff grow past the drain deadline
            // before host EOF starts the drain timer.
            tokio::time::sleep(Duration::from_millis(750)).await;
        });

        let shared = Arc::new(SharedState::new(256));
        let loop_shared = shared.clone();
        let handle = tokio::runtime::Handle::current();
        std::thread::spawn(move || {
            run_poll_loop(
                loop_shared,
                leak_poll_config(),
                NetworkPolicyHandle::new(NetworkPolicy::allow_all()),
                PortPublisherHandle::default(),
                None,
                DnsConfig::default(),
                Default::default(),
                BoundPublishedPorts::default(),
                tokio::sync::watch::channel(Arc::new(Default::default())).1,
                handle,
                SecretsHandle::new(Default::default()),
            );
        });

        let send = |control, seq, ack, payload: &[u8]| {
            let mut frame = build_tcp_frame(54321, port, control, seq, ack, payload);
            let guest = IpAddress::Ipv4(Ipv4Addr::from(GUEST_IP));
            let gateway = IpAddress::Ipv4(Ipv4Addr::from(GATEWAY_IP));
            let mut ip = Ipv4Packet::new_unchecked(&mut frame[14..34]);
            ip.set_dst_addr(Ipv4Addr::from(GATEWAY_IP));
            ip.fill_checksum();
            let mut tcp = TcpPacket::new_unchecked(&mut frame[34..]);
            tcp.set_window_len(0);
            tcp.fill_checksum(&guest, &gateway);
            shared.tx_ring.push(frame).unwrap();
            shared.tx_wake.wake();
        };
        shared
            .tx_ring
            .push(build_arp_request_frame(GUEST_MAC, GUEST_IP, GATEWAY_IP))
            .unwrap();
        send(TcpControl::Syn, 1000, None, &[]);
        let server_isn = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some((seq, _, syn, _, rst)) = last_tcp_reply(&shared) {
                    assert!(!rst, "unexpected reset during handshake");
                    if syn {
                        break seq;
                    }
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("guest handshake timed out");
        send(
            TcpControl::None,
            1001,
            Some(server_isn.wrapping_add(1)),
            b"hello\n",
        );
        tokio::time::timeout(Duration::from_secs(5), sent_rx)
            .await
            .expect("host did not receive request")
            .unwrap();
        let started = std::time::Instant::now();

        // From here on, never send guest packets or wake the network thread.
        // Reading its output ring does not signal either of its wake sources.
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Some((_, _, _, fin, rst)) = last_tcp_reply(&shared) {
                    assert!(!fin, "queued response must not be discarded with FIN");
                    if rst {
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("drain deadline did not wake the idle poll loop");
        assert!(started.elapsed() >= drain_timeout, "premature reset");
        host.await.unwrap();
    }

    /// Push one guest frame, run a single ingress pass, then drain egress.
    fn ingress(
        frame: Vec<u8>,
        device: &mut SmoltcpDevice,
        iface: &mut Interface,
        sockets: &mut SocketSet<'_>,
        shared: &Arc<SharedState>,
        now: Instant,
    ) {
        shared.tx_ring.push(frame).unwrap();
        device.stage_next_frame().expect("frame should stage");
        iface.poll_ingress_single(now, device, sockets);
        loop {
            let r = iface.poll_egress(now, device, sockets);
            if matches!(r, smoltcp::iface::PollResult::None) {
                break;
            }
        }
    }

    /// Pop the newest smoltcp→guest reply and return its (seq, ack, is_syn,
    /// is_fin, is_rst). Drains all queued replies, returning the last TCP one.
    fn last_tcp_reply(shared: &Arc<SharedState>) -> Option<(i32, i32, bool, bool, bool)> {
        let mut out = None;
        while let Some(frame) = shared.rx_ring.pop() {
            if frame.len() < 34 {
                continue;
            }
            // eth(14) + ipv4(20) then TCP.
            if frame[23] != 6 {
                continue; // not TCP (e.g. ARP reply passes as non-IPv4)
            }
            let tcp = match TcpPacket::new_checked(&frame[34..]) {
                Ok(p) => p,
                Err(_) => continue,
            };
            out = Some((
                tcp.seq_number().0,
                tcp.ack_number().0,
                tcp.syn(),
                tcp.fin(),
                tcp.rst(),
            ));
        }
        out
    }

    /// Find the single tracked TCP socket's state.
    fn only_tcp_state(sockets: &SocketSet<'_>) -> Option<tcp::State> {
        for (_h, sock) in sockets.iter() {
            if let smoltcp::socket::Socket::Tcp(s) = sock {
                return Some(s.state());
            }
        }
        None
    }

    /// Policy snapshot these teardown and capacity tests admit SYNs under.
    /// They assert socket lifecycle, not policy, so an allow-all snapshot
    /// stands in for whatever the poll loop would have loaded.
    fn admitting_policy() -> Arc<NetworkPolicy> {
        Arc::new(NetworkPolicy::allow_all())
    }

    /// Drive guest→server handshake to ESTABLISHED, returning (server_isn,
    /// guest_seq_after_handshake).
    fn handshake(
        tracker: &mut TcpConnectionTracker,
        device: &mut SmoltcpDevice,
        iface: &mut Interface,
        sockets: &mut SocketSet<'_>,
        shared: &Arc<SharedState>,
        now: Instant,
        guest_port: u16,
    ) -> (i32, i32) {
        let src = SocketAddr::new(Ipv4Addr::from(GUEST_IP).into(), guest_port);
        let dst = SocketAddr::new(Ipv4Addr::from(SERVER_IP).into(), 443);

        // Pre-populate neighbor cache so smoltcp can address replies to the
        // guest without stalling on ARP.
        ingress(
            build_arp_request_frame(GUEST_MAC, GUEST_IP, GATEWAY_IP),
            device,
            iface,
            sockets,
            shared,
            now,
        );
        let _ = shared.rx_ring.pop(); // ARP reply

        let guest_isn = 1000i32;

        // 1) Guest SYN — tracker creates the listening socket first (as the
        //    real poll loop does), then smoltcp completes the handshake.
        assert!(
            tracker.create_socket(
                src,
                dst,
                admitting_policy(),
                sockets,
                TcpAcceptMode::AcceptImmediately,
                None,
            ),
            "socket creation should succeed under the limit"
        );
        ingress(
            build_tcp_frame(guest_port, 443, TcpControl::Syn, guest_isn, None, &[]),
            device,
            iface,
            sockets,
            shared,
            now,
        );
        let (server_isn, ack, is_syn, _, _) =
            last_tcp_reply(shared).expect("expected SYN-ACK from smoltcp");
        assert!(is_syn, "expected SYN flag on handshake reply");
        assert_eq!(ack, guest_isn + 1, "SYN-ACK should ack guest ISN+1");

        // 2) Guest ACK — completes the handshake.
        ingress(
            build_tcp_frame(
                guest_port,
                443,
                TcpControl::None,
                guest_isn + 1,
                Some(server_isn + 1),
                &[],
            ),
            device,
            iface,
            sockets,
            shared,
            now,
        );
        assert_eq!(
            only_tcp_state(sockets),
            Some(tcp::State::Established),
            "socket should be ESTABLISHED after handshake",
        );

        (server_isn, guest_isn + 1)
    }

    /// Complete a guest→server handshake and hand the connection to a proxy.
    fn establish(
        tracker: &mut TcpConnectionTracker,
        device: &mut SmoltcpDevice,
        iface: &mut Interface,
        sockets: &mut SocketSet<'_>,
        shared: &Arc<SharedState>,
        now: Instant,
        guest_port: u16,
    ) -> (i32, i32, Vec<NewConnection>) {
        let (server_isn, guest_seq) =
            handshake(tracker, device, iface, sockets, shared, now, guest_port);

        // Poll loop detects the established connection and spawns a proxy.
        let new_conns = tracker.take_new_connections(sockets);
        assert_eq!(
            new_conns.len(),
            1,
            "one new connection should be handed off"
        );

        (server_isn, guest_seq, new_conns)
    }

    /// A restored guest may retransmit ciphertext from a captured connection. The new
    /// proxy must reject that old stream, never treat its bytes as a new request. This
    /// only covers active traffic: an idle guest read needs separate restore fencing.
    #[test]
    fn restored_tcp_payload_is_reset_without_replaying_it() {
        let source = Arc::new(SharedState::new(64));
        let config = leak_poll_config();
        let mut source_device = SmoltcpDevice::new(source.clone(), config.mtu);
        let mut source_iface = create_interface(&mut source_device, &config);
        let mut source_sockets = SocketSet::new(vec![]);
        let mut source_tracker = TcpConnectionTracker::new(None);
        let now = smoltcp_now();
        let (server_isn, guest_seq, _source_connections) = establish(
            &mut source_tracker,
            &mut source_device,
            &mut source_iface,
            &mut source_sockets,
            &source,
            now,
            54321,
        );

        // Full restore builds a fresh host stack while retaining the guest's
        // sequence numbers. No source socket or proxy task crosses this boundary.
        let destination = Arc::new(SharedState::new(64));
        let mut device = SmoltcpDevice::new(destination.clone(), config.mtu);
        let mut iface = create_interface(&mut device, &config);
        let mut sockets = SocketSet::new(vec![]);
        let mut tracker = TcpConnectionTracker::new(None);
        ingress(
            build_arp_request_frame(GUEST_MAC, GUEST_IP, GATEWAY_IP),
            &mut device,
            &mut iface,
            &mut sockets,
            &destination,
            now,
        );
        let _ = last_tcp_reply(&destination);
        let captured_data = build_tcp_frame(
            54321,
            443,
            TcpControl::None,
            guest_seq,
            Some(server_isn + 1),
            b"captured encrypted application record",
        );
        assert!(matches!(
            classify_frame(&captured_data),
            FrameAction::Passthrough
        ));
        ingress(
            captured_data,
            &mut device,
            &mut iface,
            &mut sockets,
            &destination,
            now,
        );
        let (seq, _, syn, fin, rst) =
            last_tcp_reply(&destination).expect("stale guest stream must receive a TCP reset");
        assert!(rst && !syn && !fin);
        assert_eq!(
            seq,
            server_isn + 1,
            "reset must match the guest receive sequence"
        );
        assert!(tracker.take_new_connections(&mut sockets).is_empty());
        assert!(only_tcp_state(&sockets).is_none());
        assert_eq!(
            only_tcp_state(&source_sockets),
            Some(tcp::State::Established)
        );

        // Recovery is an application-owned new handshake, including when the OS
        // reuses the same tuple. Rejected bytes are never given to the new proxy.
        let (_, _, mut connections) = establish(
            &mut tracker,
            &mut device,
            &mut iface,
            &mut sockets,
            &destination,
            now,
            54321,
        );
        assert!(matches!(
            connections[0].from_smoltcp.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
    }

    #[test]
    fn guest_fin_propagates_half_close_without_killing_the_connection() {
        let shared = Arc::new(SharedState::new(64));
        let poll_config = leak_poll_config();
        let mut device = SmoltcpDevice::new(shared.clone(), poll_config.mtu);
        let mut iface = create_interface(&mut device, &poll_config);
        let mut sockets = SocketSet::new(vec![]);
        let mut tracker = TcpConnectionTracker::new(None);
        let now = smoltcp_now();

        let (server_isn, guest_seq, mut new_conns) = establish(
            &mut tracker,
            &mut device,
            &mut iface,
            &mut sockets,
            &shared,
            now,
            54321,
        );
        // The proxy side of the channel: a real proxy task blocks on
        // `from_smoltcp.recv()` while the connection is idle.
        let conn = new_conns.remove(0);
        let mut from_smoltcp = conn.from_smoltcp;
        let to_smoltcp = conn.to_smoltcp;

        // Guest half-closes (shutdown(SHUT_WR), or its process exits while
        // holding an idle keep-alive: no unread data => FIN, not RST).
        ingress(
            build_tcp_frame(
                54321,
                443,
                TcpControl::Fin,
                guest_seq,
                Some(server_isn + 1),
                &[],
            ),
            &mut device,
            &mut iface,
            &mut sockets,
            &shared,
            now,
        );
        assert_eq!(
            only_tcp_state(&sockets),
            Some(tcp::State::CloseWait),
            "guest FIN should move the smoltcp socket to CLOSE_WAIT",
        );

        // One relay pass propagates the half-close: the proxy task's
        // receiver disconnects, so its `recv()` returns `None` and it can
        // shut down the guest → server direction upstream.
        tracker.relay_data(&mut sockets);
        assert!(
            matches!(
                from_smoltcp.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected)
            ),
            "guest FIN must propagate EOF to the proxy task",
        );

        // The connection must NOT be torn down: a half-closed guest can
        // still receive. Pending server → guest data is still delivered.
        assert!(
            tracker.has_socket_for(
                &SocketAddr::new(Ipv4Addr::from(GUEST_IP).into(), 54321),
                &SocketAddr::new(Ipv4Addr::from(SERVER_IP).into(), 443),
            ),
            "half-closed connection must stay tracked while the proxy runs",
        );
        let payload = b"pending server response";
        to_smoltcp
            .try_send(bytes::Bytes::from_static(payload))
            .expect("server → guest channel should accept data");
        while shared.rx_ring.pop().is_some() {} // drain handshake/ACK frames
        tracker.relay_data(&mut sockets);
        loop {
            let r = iface.poll_egress(now, &mut device, &mut sockets);
            if matches!(r, smoltcp::iface::PollResult::None) {
                break;
            }
        }
        let mut delivered = false;
        while let Some(frame) = shared.rx_ring.pop() {
            if frame.windows(payload.len()).any(|w| w == payload) {
                delivered = true;
            }
        }
        assert!(
            delivered,
            "server data must still reach a half-closed guest",
        );
        assert_eq!(
            only_tcp_state(&sockets),
            Some(tcp::State::CloseWait),
            "socket must stay open (CLOSE_WAIT) while the proxy is alive",
        );
    }

    #[test]
    fn guest_fin_connection_is_reaped_after_proxy_exit() {
        let shared = Arc::new(SharedState::new(64));
        let poll_config = leak_poll_config();
        let mut device = SmoltcpDevice::new(shared.clone(), poll_config.mtu);
        let mut iface = create_interface(&mut device, &poll_config);
        let mut sockets = SocketSet::new(vec![]);
        let mut tracker = TcpConnectionTracker::new(None);
        let now = smoltcp_now();

        let (server_isn, guest_seq, mut new_conns) = establish(
            &mut tracker,
            &mut device,
            &mut iface,
            &mut sockets,
            &shared,
            now,
            54321,
        );
        let conn = new_conns.remove(0);
        let from_smoltcp = conn.from_smoltcp;
        let to_smoltcp = conn.to_smoltcp;

        // Guest FIN, then a relay pass to propagate the half-close.
        ingress(
            build_tcp_frame(
                54321,
                443,
                TcpControl::Fin,
                guest_seq,
                Some(server_isn + 1),
                &[],
            ),
            &mut device,
            &mut iface,
            &mut sockets,
            &shared,
            now,
        );
        tracker.relay_data(&mut sockets);

        // The proxy task exits (upstream closed after seeing our FIN) and
        // drops its channel ends.
        drop(from_smoltcp);
        drop(to_smoltcp);

        // The tracker detects the proxy exit and closes the socket: the
        // guest gets our FIN (CLOSE_WAIT → LAST_ACK)...
        while shared.rx_ring.pop().is_some() {} // drain handshake/ACK frames
        tracker.relay_data(&mut sockets);
        loop {
            let r = iface.poll_egress(now, &mut device, &mut sockets);
            if matches!(r, smoltcp::iface::PollResult::None) {
                break;
            }
        }
        let (fin_seq, _, _, is_fin, _) =
            last_tcp_reply(&shared).expect("expected FIN toward the guest");
        assert!(is_fin, "proxy exit after guest FIN must FIN the guest side");

        // ...and the guest's final ACK completes the close.
        ingress(
            build_tcp_frame(
                54321,
                443,
                TcpControl::None,
                guest_seq + 1,
                Some(fin_seq + 1),
                &[],
            ),
            &mut device,
            &mut iface,
            &mut sockets,
            &shared,
            now,
        );
        tracker.relay_data(&mut sockets);
        tracker.cleanup_closed(&mut sockets);

        // The socket is reaped and the table slot is free again — no
        // CLOSE_WAIT orphan pinning a slot until the table fills.
        assert!(
            !tracker.has_socket_for(
                &SocketAddr::new(Ipv4Addr::from(GUEST_IP).into(), 54321),
                &SocketAddr::new(Ipv4Addr::from(SERVER_IP).into(), 443),
            ),
            "connection must be evicted after FIN + proxy exit",
        );
        assert_eq!(
            only_tcp_state(&sockets),
            None,
            "socket must be removed from the socket set",
        );
    }

    #[test]
    fn guest_rst_is_cleaned_up() {
        let shared = Arc::new(SharedState::new(64));
        let poll_config = leak_poll_config();
        let mut device = SmoltcpDevice::new(shared.clone(), poll_config.mtu);
        let mut iface = create_interface(&mut device, &poll_config);
        let mut sockets = SocketSet::new(vec![]);
        let mut tracker = TcpConnectionTracker::new(None);
        let now = smoltcp_now();

        let (server_isn, guest_seq, mut new_conns) = establish(
            &mut tracker,
            &mut device,
            &mut iface,
            &mut sockets,
            &shared,
            now,
            54322,
        );
        let conn = new_conns.remove(0);
        let mut from_smoltcp = conn.from_smoltcp;
        let _to_smoltcp = conn.to_smoltcp;

        // Guest aborts the connection (RST) instead of closing it cleanly.
        ingress(
            build_tcp_frame(
                54322,
                443,
                TcpControl::Rst,
                guest_seq,
                Some(server_isn + 1),
                &[],
            ),
            &mut device,
            &mut iface,
            &mut sockets,
            &shared,
            now,
        );

        // Maintenance reaps the Closed socket and drops the proxy channel.
        for _ in 0..8 {
            tracker.relay_data(&mut sockets);
            tracker.cleanup_closed(&mut sockets);
            let _ = iface.poll_egress(now, &mut device, &mut sockets);
        }

        assert!(
            !tracker.has_socket_for(
                &SocketAddr::new(Ipv4Addr::from(GUEST_IP).into(), 54322),
                &SocketAddr::new(Ipv4Addr::from(SERVER_IP).into(), 443),
            ),
            "RST connection should be evicted from the tracker",
        );
        // The proxy task's receiver IS disconnected => `recv()` returns None
        // => the proxy breaks its relay loop => the upstream socket is closed.
        assert!(
            matches!(
                from_smoltcp.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected)
            ),
            "RST teardown must close the proxy channel (clean, no orphan)",
        );
    }

    #[test]
    fn closed_slot_is_reused_under_pressure_but_pending_reset_is_sent_first() {
        let shared = Arc::new(SharedState::new(64));
        let config = leak_poll_config();
        let mut device = SmoltcpDevice::new(shared.clone(), config.mtu);
        let mut iface = create_interface(&mut device, &config);
        let mut sockets = SocketSet::new(vec![]);
        let mut tracker = TcpConnectionTracker::new(NonZeroUsize::new(1));
        let now = smoltcp_now();
        handshake(
            &mut tracker,
            &mut device,
            &mut iface,
            &mut sockets,
            &shared,
            now,
            40000,
        );
        let handle = sockets.iter().next().unwrap().0;
        sockets.get_mut::<tcp::Socket>(handle).abort();
        tracker.cleanup_closed(&mut sockets);
        assert_eq!(
            only_tcp_state(&sockets),
            Some(tcp::State::Closed),
            "pending RST must not be lost during cleanup"
        );
        let src = SocketAddr::new(Ipv4Addr::from(GUEST_IP).into(), 40001);
        let dst = SocketAddr::new(Ipv4Addr::from(SERVER_IP).into(), 443);
        assert!(!tracker.create_socket(
            src,
            dst,
            Arc::new(NetworkPolicy::none()),
            &mut sockets,
            TcpAcceptMode::Reject,
            None,
        ));
        assert_eq!(
            tracker.rejected_connections(),
            0,
            "policy denials are not cap rejections"
        );
        assert!(
            !tracker.create_socket(
                src,
                dst,
                admitting_policy(),
                &mut sockets,
                TcpAcceptMode::AcceptImmediately,
                None,
            ),
            "the pending reset still owns its socket budget"
        );
        assert_eq!(tracker.rejected_connections(), 1);
        loop {
            if matches!(
                iface.poll_egress(now, &mut device, &mut sockets),
                smoltcp::iface::PollResult::None
            ) {
                break;
            }
        }
        let (_, _, _, _, rst) = last_tcp_reply(&shared).expect("RST must reach guest");
        assert!(rst);
        // No periodic cleanup call: allocating the next SYN reclaims the slot.
        assert!(tracker.create_socket(
            src,
            dst,
            admitting_policy(),
            &mut sockets,
            TcpAcceptMode::AcceptImmediately,
            None,
        ));
        assert_eq!(
            tracker.rejected_connections(),
            1,
            "admitted retries do not increment it"
        );
        assert!(!tracker.has_socket_for(
            &SocketAddr::new(Ipv4Addr::from(GUEST_IP).into(), 40000),
            &dst
        ));
    }

    #[test]
    fn reset_during_handshake_does_not_leave_an_idle_listener_at_capacity() {
        let shared = Arc::new(SharedState::new(64));
        let config = leak_poll_config();
        let mut device = SmoltcpDevice::new(shared.clone(), config.mtu);
        let mut iface = create_interface(&mut device, &config);
        let mut sockets = SocketSet::new(vec![]);
        let mut tracker = TcpConnectionTracker::new(NonZeroUsize::new(1));
        let now = smoltcp_now();
        ingress(
            build_arp_request_frame(GUEST_MAC, GUEST_IP, GATEWAY_IP),
            &mut device,
            &mut iface,
            &mut sockets,
            &shared,
            now,
        );
        let src = SocketAddr::new(Ipv4Addr::from(GUEST_IP).into(), 40000);
        let dst = SocketAddr::new(Ipv4Addr::from(SERVER_IP).into(), 443);
        assert!(tracker.create_socket(
            src,
            dst,
            admitting_policy(),
            &mut sockets,
            TcpAcceptMode::AcceptImmediately,
            None,
        ));
        ingress(
            build_tcp_frame(40000, 443, TcpControl::Syn, 1000, None, &[]),
            &mut device,
            &mut iface,
            &mut sockets,
            &shared,
            now,
        );
        let (server_seq, _, syn, _, _) = last_tcp_reply(&shared).unwrap();
        assert!(syn);
        assert_eq!(only_tcp_state(&sockets), Some(tcp::State::SynReceived));
        ingress(
            build_tcp_frame(40000, 443, TcpControl::Rst, 1001, Some(server_seq + 1), &[]),
            &mut device,
            &mut iface,
            &mut sockets,
            &shared,
            now,
        );
        assert_eq!(only_tcp_state(&sockets), Some(tcp::State::Listen));
        let next_src = SocketAddr::new(Ipv4Addr::from(GUEST_IP).into(), 40001);
        assert!(tracker.create_socket(
            next_src,
            dst,
            admitting_policy(),
            &mut sockets,
            TcpAcceptMode::AcceptImmediately,
            None,
        ));
        assert!(!tracker.has_socket_for(&src, &dst));
    }

    #[test]
    fn connection_pressure_preserves_time_wait_protection() {
        let shared = Arc::new(SharedState::new(64));
        let config = leak_poll_config();
        let mut device = SmoltcpDevice::new(shared.clone(), config.mtu);
        let mut iface = create_interface(&mut device, &config);
        let mut sockets = SocketSet::new(vec![]);
        let mut tracker = TcpConnectionTracker::new(NonZeroUsize::new(1));
        let now = smoltcp_now();
        let (_, guest_seq) = handshake(
            &mut tracker,
            &mut device,
            &mut iface,
            &mut sockets,
            &shared,
            now,
            40000,
        );
        let handle = sockets.iter().next().unwrap().0;
        sockets.get_mut::<tcp::Socket>(handle).close();
        loop {
            if matches!(
                iface.poll_egress(now, &mut device, &mut sockets),
                smoltcp::iface::PollResult::None
            ) {
                break;
            }
        }
        let (fin_seq, _, _, fin, _) = last_tcp_reply(&shared).unwrap();
        assert!(fin);
        ingress(
            build_tcp_frame(
                40000,
                443,
                TcpControl::None,
                guest_seq,
                Some(fin_seq + 1),
                &[],
            ),
            &mut device,
            &mut iface,
            &mut sockets,
            &shared,
            now,
        );
        ingress(
            build_tcp_frame(
                40000,
                443,
                TcpControl::Fin,
                guest_seq,
                Some(fin_seq + 1),
                &[],
            ),
            &mut device,
            &mut iface,
            &mut sockets,
            &shared,
            now,
        );
        assert_eq!(only_tcp_state(&sockets), Some(tcp::State::TimeWait));
        tracker.cleanup_closed(&mut sockets);
        let src = SocketAddr::new(Ipv4Addr::from(GUEST_IP).into(), 40001);
        let dst = SocketAddr::new(Ipv4Addr::from(SERVER_IP).into(), 443);
        assert!(!tracker.create_socket(
            src,
            dst,
            admitting_policy(),
            &mut sockets,
            TcpAcceptMode::AcceptImmediately,
            None,
        ));
        assert_eq!(only_tcp_state(&sockets), Some(tcp::State::TimeWait));
    }

    #[test]
    fn full_connection_table_refuses_new_sockets() {
        // Once the table is full, new guest connections are refused. Uses a
        // small max to avoid 256 full handshakes; the gating logic is
        // identical to the 256 default.
        let mut tracker = TcpConnectionTracker::new(NonZeroUsize::new(4));
        let mut sockets = SocketSet::new(vec![]);
        let shared = Arc::new(SharedState::new(64));
        let config = leak_poll_config();
        let mut device = SmoltcpDevice::new(shared.clone(), config.mtu);
        let mut iface = create_interface(&mut device, &config);
        let now = smoltcp_now();
        let dst = SocketAddr::new(Ipv4Addr::from(SERVER_IP).into(), 443);

        for port in 40000u16..40004 {
            handshake(
                &mut tracker,
                &mut device,
                &mut iface,
                &mut sockets,
                &shared,
                now,
                port,
            );
        }
        // Table full (4 slots held). The 5th guest SYN gets no socket — which
        // in the poll loop means smoltcp emits RST / no reply => the guest
        // sees egress as unreachable.
        let src = SocketAddr::new(Ipv4Addr::from(GUEST_IP).into(), 40004);
        assert!(
            !tracker.create_socket(
                src,
                dst,
                admitting_policy(),
                &mut sockets,
                TcpAcceptMode::AcceptImmediately,
                None,
            ),
            "creation at the limit must be refused",
        );
    }

    #[test]
    fn guest_fin_before_proxy_spawn_is_handed_off() {
        let shared = Arc::new(SharedState::new(64));
        let poll_config = leak_poll_config();
        let mut device = SmoltcpDevice::new(shared.clone(), poll_config.mtu);
        let mut iface = create_interface(&mut device, &poll_config);
        let mut sockets = SocketSet::new(vec![]);
        let mut tracker = TcpConnectionTracker::new(None);
        let now = smoltcp_now();
        let guest_port = 54323;
        let (server_isn, guest_seq) = handshake(
            &mut tracker,
            &mut device,
            &mut iface,
            &mut sockets,
            &shared,
            now,
            guest_port,
        );

        // The production poll loop drains every queued guest frame before
        // taking new connections, so the FIN can be processed before the
        // proxy task is spawned.
        ingress(
            build_tcp_frame(
                guest_port,
                443,
                TcpControl::Fin,
                guest_seq,
                Some(server_isn + 1),
                &[],
            ),
            &mut device,
            &mut iface,
            &mut sockets,
            &shared,
            now,
        );
        assert_eq!(
            only_tcp_state(&sockets),
            Some(tcp::State::CloseWait),
            "guest FIN should arrive before the proxy handoff",
        );

        let new_conns = tracker.take_new_connections(&mut sockets);
        assert_eq!(
            new_conns.len(),
            1,
            "a connection that reached CLOSE_WAIT still needs a proxy task",
        );
    }
}
