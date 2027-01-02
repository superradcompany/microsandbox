//! Bidirectional TCP proxy: smoltcp socket ↔ channels ↔ tokio socket.
//!
//! Each outbound guest TCP connection gets a proxy task that opens a real
//! TCP connection to the destination via tokio and relays data between the
//! channel pair (connected to the smoltcp socket in the poll loop) and the
//! real server.

use std::borrow::Cow;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use super::connection::ProxyConnectState;
#[cfg(test)]
use super::connection::ProxyConnectStatus;
use super::upstream::UpstreamTcpTarget;
use crate::engine::addr::strip_fqdn_dot;
use crate::engine::dns::forwarder::DnsForwarderHandle;
use crate::engine::http_deny::classify_http_request;
use crate::engine::secrets::config::SecretsConfigExt;
use crate::engine::tls::proxy::TlsProxy;
use crate::engine::tls::sni;
use crate::engine::tls::state::TlsState;
use crate::netstack::shared::SharedState;
use crate::policy::{EgressEvaluation, HostnameSource, NetworkPolicy, Protocol};
use crate::proxy::ResolvedOutboundProxy;
use crate::secrets::config::{SecretViolationAction, SecretsConfig};
use crate::secrets::handle::SecretsHandle;
use crate::secrets::handler::{
    SecretsHandler, first_line_is_not_http_request, is_http2_preface_prefix,
    looks_like_http_request_prefix,
};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Buffer size for reading from the real server.
const SERVER_READ_BUF_SIZE: usize = 16384;

/// Max bytes buffered while reading the proxy's CONNECT response headers.
const CONNECT_RESP_LIMIT: usize = 8192;

/// Max bytes to buffer while peeking for the ClientHello's SNI.
pub(crate) const PEEK_BUF_SIZE: usize = 16384;

/// Upper bound on time spent buffering the first flight before
/// falling back to a cache-only egress decision.
pub(crate) const PEEK_BUDGET: Duration = Duration::from_secs(5);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[derive(Debug)]
struct ConnectRequest {
    bytes: Vec<u8>,
    header_end: usize,
    target: ConnectTarget,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ConnectTarget {
    host: String,
    port: u16,
    expected_sni: Option<String>,
}

/// Buffered guest bytes and response progress during protocol classification.
struct FirstFlight {
    bytes: Vec<u8>,
    is_tls: bool,
    upstream_response_started: bool,
}

/// Per-connection TCP proxy task and the state it owns.
pub(crate) struct TcpProxy {
    /// Already-open host socket, reused instead of dialing `connect_target`.
    upstream: Option<TcpStream>,
    guest_dst: SocketAddr,
    connect_target: UpstreamTcpTarget,
    from_smoltcp: mpsc::Receiver<Bytes>,
    to_smoltcp: mpsc::Sender<Bytes>,
    shared: Arc<SharedState>,
    network_policy: Arc<NetworkPolicy>,
    secrets: SecretsHandle,
    tls_state: Option<Arc<TlsState>>,
    strict: bool,
    proxy_connect: Arc<ProxyConnectState>,
    outbound_proxy: Option<Arc<ResolvedOutboundProxy>>,
    dns_forwarder: DnsForwarderHandle,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl ConnectRequest {
    fn header_bytes(&self) -> &[u8] {
        &self.bytes[..self.header_end]
    }

    fn post_header_bytes(&self) -> &[u8] {
        &self.bytes[self.header_end..]
    }
}

impl ConnectTarget {
    fn is_intercepted(&self, tls_state: &TlsState) -> bool {
        tls_state.config.intercepted_ports.contains(&self.port)
    }

    fn guest_dst(&self, fallback: SocketAddr, shared: &SharedState) -> SocketAddr {
        if let Ok(ip) = self.host.parse::<IpAddr>() {
            return SocketAddr::new(ip, self.port);
        }

        if self.host.eq_ignore_ascii_case(crate::HOST_ALIAS) {
            match fallback.ip() {
                IpAddr::V4(_) => {
                    if let Some(ip) = shared.gateway_ipv4() {
                        return SocketAddr::new(IpAddr::V4(ip), self.port);
                    }
                }
                IpAddr::V6(_) => {
                    if let Some(ip) = shared.gateway_ipv6() {
                        return SocketAddr::new(IpAddr::V6(ip), self.port);
                    }
                }
            }
            if let Some(ip) = shared.gateway_ipv4() {
                return SocketAddr::new(IpAddr::V4(ip), self.port);
            }
            if let Some(ip) = shared.gateway_ipv6() {
                return SocketAddr::new(IpAddr::V6(ip), self.port);
            }
        }

        // A domain target has no known IP until the remote proxy resolves it.
        SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), self.port)
    }
}

impl TcpProxy {
    /// Create a proxy for a guest TCP connection.
    ///
    /// Check the rules against the address the guest chose (`guest_dst`). Reuse
    /// `upstream` if supplied; otherwise, connect to `connect_target` once allowed.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        upstream: Option<TcpStream>,
        guest_dst: SocketAddr,
        connect_target: UpstreamTcpTarget,
        from_smoltcp: mpsc::Receiver<Bytes>,
        to_smoltcp: mpsc::Sender<Bytes>,
        shared: Arc<SharedState>,
        network_policy: Arc<NetworkPolicy>,
        secrets: SecretsHandle,
        tls_state: Option<Arc<TlsState>>,
        strict: bool,
        proxy_connect: Arc<ProxyConnectState>,
        outbound_proxy: Option<Arc<ResolvedOutboundProxy>>,
        dns_forwarder: DnsForwarderHandle,
    ) -> Self {
        Self {
            upstream,
            guest_dst,
            connect_target,
            from_smoltcp,
            to_smoltcp,
            shared,
            network_policy,
            secrets,
            tls_state,
            strict,
            proxy_connect,
            outbound_proxy,
            dns_forwarder,
        }
    }

    /// Run the TCP proxy task to completion.
    pub(crate) async fn run(self) {
        let guest_dst = self.guest_dst;
        let connect_dst = self.connect_target.primary();

        if let Err(error) = self.try_run().await {
            tracing::debug!(
                dst = %connect_dst,
                %guest_dst,
                %error,
                "TCP proxy task ended",
            );
        }
    }

    /// Drive the TCP proxy to completion, returning operational failures.
    async fn try_run(self) -> io::Result<()> {
        let Self {
            upstream,
            guest_dst,
            connect_target,
            mut from_smoltcp,
            to_smoltcp,
            shared,
            network_policy,
            secrets: secret_store,
            tls_state,
            strict,
            proxy_connect,
            outbound_proxy,
            dns_forwarder,
        } = self;

        // Mirror the SYN-time policy walk so only flows that actually reached a
        // hostname rule wait for client bytes. A domain rule elsewhere in the
        // policy must not stall unrelated or server-first traffic.
        let hostname_policy_deferred = match network_policy.evaluate_egress_with_source(
            guest_dst,
            Protocol::Tcp,
            &shared,
            HostnameSource::Deferred,
        ) {
            EgressEvaluation::Allow => false,
            EgressEvaluation::DeferUntilHostname => true,
            // Preserve the existing fail-closed path if a DNS-cache binding
            // expires between the SYN evaluation and proxy startup.
            EgressEvaluation::Deny => network_policy.has_domain_rules(),
        };

        // Pre-connect peek is only for domain policy: the hostname has to be known
        // before we dial upstream so a Deny never opens a connection. Secrets do
        // *not* gate the connect, so they no longer force a peek here — that work is
        // deferred to `classify_first_flight` after the socket is open, where it can
        // run without stalling server-first protocols (see below).
        let peek_started = tokio::time::Instant::now();
        let (mut initial_buf, raw_sni) = if hostname_policy_deferred {
            peek_for_sni(&mut from_smoltcp, PEEK_BUF_SIZE, PEEK_BUDGET).await
        } else {
            (Vec::new(), None)
        };
        let sni = match raw_sni.as_deref().map(sni::canonical_hostname).transpose() {
            Ok(sni) => sni,
            Err(error) => {
                proxy_connect.mark_policy_denied();
                shared.proxy_wake.wake();
                return Err(error);
            }
        };

        // Re-evaluate egress against the *guest* dst — the address the
        // guest dialed, not the post-rewrite host-side address. SNI
        // refines over-allow when the cache matched a shared CDN IP;
        // CacheOnly is the non-TLS fallback path so Domain rules still
        // gate plain HTTP / SSH / etc.
        let (network_policy, strict) = proxy_connect.current_enforcement(&network_policy, strict);
        let strict_hostname_only = if hostname_policy_deferred {
            const MAX_ENFORCEMENT_RETRIES: usize = 4;
            let mut retries = 0usize;
            let mut verified_sni: Option<&str> = None;
            let (evaluation, allowed_by_hostname, strict, denied_source_label, pre_eval_names) = loop {
                let (current_policy, current_strict, eval_gen) =
                    proxy_connect.current_enforcement_snapshot(&network_policy, strict);
                let pre_eval_names = shared.flow_hostnames(guest_dst.ip());
                let source = proxy_connect.policy_source(guest_dst, sni.as_deref());
                let source_label = source.label();
                let (evaluation, allowed_by_hostname, revalidated) = current_policy
                    .evaluate_tcp_egress_revalidating(guest_dst, &shared, source, &dns_forwarder)
                    .await;
                if !matches!(evaluation, EgressEvaluation::Allow) {
                    break (
                        evaluation,
                        allowed_by_hostname,
                        current_strict,
                        source_label,
                        pre_eval_names,
                    );
                }
                if revalidated && sni.is_some() {
                    verified_sni = sni.as_deref();
                }
                let (_, _, latest_gen) =
                    proxy_connect.current_enforcement_snapshot(&network_policy, strict);
                if latest_gen == eval_gen {
                    break (
                        evaluation,
                        allowed_by_hostname,
                        current_strict,
                        source_label,
                        pre_eval_names,
                    );
                }
                retries += 1;
                if retries >= MAX_ENFORCEMENT_RETRIES {
                    break (
                        EgressEvaluation::Deny,
                        false,
                        current_strict,
                        source_label,
                        pre_eval_names,
                    );
                }
            };

            match evaluation {
                EgressEvaluation::Allow => {
                    proxy_connect.retain_admission_dns_evidence(
                        guest_dst,
                        &shared,
                        &pre_eval_names,
                        verified_sni,
                    );
                    if let Some(name) = sni.as_deref() {
                        proxy_connect.record_hostname(name);
                    }
                    proxy_connect.mark_admission_complete();
                    let require_http = strict && allowed_by_hostname;
                    if require_http && first_flight_is_opaque(sni.as_deref(), &initial_buf) {
                        tracing::debug!(
                            sni = sni.as_deref(),
                            dst = %guest_dst,
                            "TCP egress denied by strict hostname policy",
                        );
                        proxy_connect.mark_policy_denied();
                        shared.proxy_wake.wake();
                        return Ok(());
                    }
                    require_http
                }
                EgressEvaluation::Deny => {
                    tracing::debug!(
                        dst = %guest_dst,
                        source = denied_source_label,
                        "TCP egress denied by domain policy",
                    );
                    if shared.http_deny_response_enabled() {
                        initial_buf = peek_for_http_request(
                            &mut from_smoltcp,
                            initial_buf,
                            PEEK_BUF_SIZE,
                            PEEK_BUDGET.saturating_sub(peek_started.elapsed()),
                        )
                        .await;
                    }
                    return deny_http_or_close(
                        guest_dst,
                        sni.as_deref(),
                        &initial_buf,
                        to_smoltcp,
                        &shared,
                        &proxy_connect,
                    )
                    .await;
                }
                EgressEvaluation::DeferUntilHostname => {
                    debug_assert!(false, "DeferUntilHostname leaked into TCP proxy task");
                    if shared.http_deny_response_enabled() {
                        initial_buf = peek_for_http_request(
                            &mut from_smoltcp,
                            initial_buf,
                            PEEK_BUF_SIZE,
                            PEEK_BUDGET.saturating_sub(peek_started.elapsed()),
                        )
                        .await;
                    }
                    return deny_http_or_close(
                        guest_dst,
                        sni.as_deref(),
                        &initial_buf,
                        to_smoltcp,
                        &shared,
                        &proxy_connect,
                    )
                    .await;
                }
            }
        } else {
            proxy_connect.retain_admission_dns_evidence(guest_dst, &shared, &[], None);
            proxy_connect.mark_admission_complete();
            false
        };

        // A policy-required peek may already have captured a CONNECT request.
        // Otherwise the post-connect paths below classify it without delaying
        // server-first protocols.
        if let Some(tls_state) = tls_state.clone()
            && !initial_buf.is_empty()
            && could_be_connect_request(&initial_buf)
        {
            return handle_connect_tunnel(
                guest_dst,
                connect_target,
                initial_buf,
                from_smoltcp,
                to_smoltcp,
                shared,
                network_policy,
                tls_state,
                strict,
                proxy_connect,
                outbound_proxy,
                upstream,
                dns_forwarder.clone(),
            )
            .await;
        }

        // Connect upstream *before* finishing the secrets-side classification. A
        // server-first protocol (SSH, SMTP, a database) sends nothing until it has
        // seen the server's banner; with the socket already open we can relay that
        // banner while we wait, instead of burning the peek budget pre-connect.
        let stream = match upstream {
            Some(stream) => stream,
            None => {
                connect_target
                    .connect(&proxy_connect, &shared, outbound_proxy.as_deref())
                    .await?
            }
        };
        let connect_dst = stream.peer_addr().unwrap_or(connect_target.primary());
        let (mut server_rx, mut server_tx) = stream.into_split();

        // Finish classifying the first flight (TLS vs plain HTTP) and, for
        // plain-HTTP candidates, gather a full header block — without blocking the
        // server→guest direction. When domain rules already peeked, `initial_buf`
        // is reused and this is cheap; with no secrets it is skipped entirely
        // (`is_tls` only matters for deciding whether to build the handler).
        // Without secrets, only a flow that reached a hostname rule has an
        // authority to keep honest. A flow an address or group rule admitted outright is not
        // HTTP by assumption: a line protocol whose verbs resemble a request
        // line (NATS `CONNECT`/`SUB`/`HPUB`) must not be withheld or blocked
        // because a domain rule exists elsewhere in the policy.
        let enforce_http_authority = hostname_policy_deferred;

        // Keep per-request policy validation for secret-bearing flows. Unlike
        // the fixed-host handler, it permits any-host secrets across allowed
        // Host changes while still pinning host-scoped secrets to their host.
        let secrets = secret_store.load();
        let inspect_secrets_with_policy =
            network_policy.has_domain_rules() && !secrets.secrets.is_empty();
        let want_headers = enforce_http_authority
            || inspect_secrets_with_policy
            || secrets.has_plain_http_candidates()
            || secrets.has_host_scoped_secrets();

        let FirstFlight {
            bytes: initial_buf,
            is_tls,
            mut upstream_response_started,
        } = if want_headers {
            classify_first_flight(
                initial_buf,
                &mut from_smoltcp,
                &mut server_rx,
                &to_smoltcp,
                &shared,
                want_headers,
                PEEK_BUF_SIZE,
                PEEK_BUDGET,
            )
            .await?
        } else {
            FirstFlight {
                bytes: initial_buf,
                is_tls: false,
                upstream_response_started: false,
            }
        };

        // A proxy sends nothing before the client's CONNECT, so a flow whose
        // server has already spoken (a NATS server sends `INFO` before the
        // client's `CONNECT {...}` line) never takes the CONNECT path.
        if let Some(tls_state) = tls_state.clone()
            && !upstream_response_started
            && could_be_connect_request(&initial_buf)
        {
            // A policy-required peek can miss a client whose first bytes arrive
            // after we dial upstream. Once classify_first_flight has captured the
            // request, rejoin the already-open proxy socket and use the CONNECT path
            // so intercepted tunnels still get TLS substitution and policy checks.
            let proxy_stream = server_rx
                .reunite(server_tx)
                .map_err(|_| io::Error::other("failed to reunite proxy stream halves"))?;
            return handle_connect_tunnel(
                guest_dst,
                connect_target,
                initial_buf,
                from_smoltcp,
                to_smoltcp,
                shared,
                network_policy,
                tls_state,
                strict,
                proxy_connect,
                outbound_proxy,
                Some(proxy_stream),
                dns_forwarder.clone(),
            )
            .await;
        }

        // Only a flow with nothing sent in either direction can still turn
        // out to be a CONNECT: a non-empty `initial_buf` is replayed upstream
        // next, and a server byte already rules out a proxy.
        let mut late_connect_state = if upstream_response_started || !initial_buf.is_empty() {
            None
        } else {
            tls_state
        };
        let http_host = extract_http_host(&initial_buf);
        // HTTP/2 has no HTTP/1 Host to pin scoped secrets to. For flows already
        // admitted by address/default policy, preserve the invalid-host handler:
        // it checks HPACK and blocks unverified secrets without rejecting normal
        // HTTP/2 traffic. Hostname-admitted flows still require authority checks.
        let mut secrets_handler: Option<SecretsHandler> = if is_tls {
            None
        } else if enforce_http_authority || (inspect_secrets_with_policy && http_host.is_some()) {
            let host = http_host.unwrap_or_default();
            Some(
                SecretsHandler::new_plain_http_policy(
                    &secrets,
                    &host,
                    guest_dst,
                    network_policy.clone(),
                    shared.clone(),
                )
                .with_require_http(strict_hostname_only),
            )
        } else if !secrets.secrets.is_empty() {
            Some(match http_host {
                Some(host) if proxy_connect.policy_handle().is_none() => {
                    SecretsHandler::new_plain_http(&secrets, &host, guest_dst.ip(), &shared)
                }
                Some(host) => SecretsHandler::new_plain_http_policy(
                    &secrets,
                    &host,
                    guest_dst,
                    network_policy.clone(),
                    shared.clone(),
                ),
                None => SecretsHandler::new_plain_http_invalid_host(&secrets),
            })
        } else {
            None
        };

        let mut first_flight = Some(Vec::new());
        name_from_first_flight(&mut first_flight, &initial_buf, &proxy_connect);
        if let Some(handler) = secrets_handler.as_mut() {
            handler.follow_secrets(&secret_store, &secrets);
            handler.follow_network_policy(
                proxy_connect.policy_handle(),
                proxy_connect.flow_names_arc(guest_dst),
            );
        }
        drop(secrets);
        let (denied, mut last_checked_gen) =
            connection_denied(&proxy_connect, &network_policy, guest_dst, &shared);
        if denied {
            return Ok(());
        }
        let mut last_checked_hostname = proxy_connect.hostname().is_some();
        let mut last_checked_tunnel = proxy_connect.has_tunnel_destination();

        // Replay the buffered first flight — run through secrets handler first.
        if !initial_buf.is_empty() {
            let out: Cow<[u8]> = match secrets_handler.as_mut() {
                Some(h) => match h.substitute(&initial_buf) {
                    // Borrow the input when nothing was substituted; only a chunk
                    // that actually carries a placeholder is reallocated.
                    Ok(cow) => cow,
                    Err(action) => {
                        if matches!(action, SecretViolationAction::BlockAndTerminate) {
                            shared.trigger_termination();
                        } else if shared.secret_deny_response_enabled()
                            && !upstream_response_started
                            && let Some(response) = shared.secret_denial_response(h)
                        {
                            let _ = to_smoltcp.send(Bytes::from(response)).await;
                            shared.proxy_wake.wake();
                        }
                        return Ok(());
                    }
                },
                None => Cow::Borrowed(&initial_buf),
            };
            if !out.is_empty() {
                if let Err(e) = server_tx.write_all(&out).await {
                    tracing::debug!(dst = %connect_dst, error = %e, "replay of buffered first flight failed");
                    return Ok(());
                }
                if let Err(e) = server_tx.flush().await {
                    tracing::debug!(dst = %connect_dst, error = %e, "flush after first flight failed");
                    return Ok(());
                }
            }
        }

        let mut server_buf = vec![0u8; SERVER_READ_BUF_SIZE];

        // Bidirectional relay using tokio::select!.
        //
        // guest → server: receive from channel, write to server socket.
        // server → guest: read from server socket, hold at most one chunk when
        // the bounded guest channel is full, and flush it via `reserve()` so
        // guest → server forwarding is never stalled by an unread reply.
        let mut guest_eof = false;
        let mut pending_to_guest: Option<Bytes> = None;
        let mut late_connect_handoff: Option<(Arc<TlsState>, Vec<u8>)> = None;
        loop {
            tokio::select! {
                // Guest → server: substitute placeholders before forwarding.
                data = from_smoltcp.recv(), if !guest_eof => {
                    match data {
                        Some(bytes) => {
                            name_from_first_flight(&mut first_flight, &bytes, &proxy_connect);
                            let current_gen = proxy_connect.policy_generation();
                            let has_hostname = proxy_connect.hostname().is_some();
                            let has_tunnel = proxy_connect.has_tunnel_destination();
                            if current_gen != last_checked_gen
                                || has_hostname != last_checked_hostname
                                || has_tunnel != last_checked_tunnel
                            {
                                last_checked_hostname = has_hostname;
                                last_checked_tunnel = has_tunnel;
                                let (denied, checked_gen) = connection_denied(
                                    &proxy_connect,
                                    &network_policy,
                                    guest_dst,
                                    &shared,
                                );
                                last_checked_gen = checked_gen;
                                if denied {
                                    break;
                                }
                            }
                            if secrets_handler.is_none()
                                && proxy_connect.policy_handle().is_some()
                                && classify_http_request(&bytes) == Some(true)
                            {
                                let host = extract_http_host(&bytes).unwrap_or_default();
                                let secrets = secret_store.load();
                                let mut handler = SecretsHandler::new_plain_http_policy(
                                    &secrets, &host, guest_dst, network_policy.clone(), shared.clone(),
                                );
                                handler.follow_secrets(&secret_store, &secrets);
                                handler.follow_network_policy(
                                    proxy_connect.policy_handle(),
                                    proxy_connect.flow_names_arc(guest_dst),
                                );
                                secrets_handler = Some(handler);
                            }
                            if let Some(tls_state) = late_connect_state.take()
                                && could_be_connect_request(&bytes)
                            {
                                // The first guest bytes can arrive after both peek
                                // windows have completed. Nothing has been written
                                // to the proxy socket yet, so this is still a valid
                                // point to switch into CONNECT tunnel handling.
                                late_connect_handoff = Some((tls_state, bytes.to_vec()));
                                break;
                            }
                            // No handler (no secrets / TLS) is the common path: forward
                            // the chunk borrowed, with no per-chunk allocation or copy.
                            let out: Cow<[u8]> = match secrets_handler.as_mut() {
                                Some(h) => match h.substitute(&bytes) {
                                    Ok(cow) => cow,
                                    Err(action) => {
                                        if matches!(action, SecretViolationAction::BlockAndTerminate)
                                        {
                                            shared.trigger_termination();
                                        } else if shared.secret_deny_response_enabled()
                                            && !upstream_response_started
                                            && let Some(response) = shared.secret_denial_response(h)
                                        {
                                            let _ = to_smoltcp.send(Bytes::from(response)).await;
                                            shared.proxy_wake.wake();
                                        }
                                        break;
                                    }
                                },
                                None => Cow::Borrowed(&bytes),
                            };
                            if !out.is_empty() {
                                if let Err(e) = server_tx.write_all(&out).await {
                                    tracing::debug!(dst = %connect_dst, error = %e, "write to server failed");
                                    break;
                                }
                                if let Err(e) = server_tx.flush().await {
                                    tracing::debug!(dst = %connect_dst, error = %e, "flush to server failed");
                                    break;
                                }
                            }
                        }
                        // Channel closed — the guest half-closed (FIN) or the
                        // connection was torn down. Propagate the half-close:
                        // stop sending upstream but keep relaying server →
                        // guest until the server closes.
                        None => {
                            guest_eof = true;
                            if server_tx.shutdown().await.is_err() {
                                break;
                            }
                        }
                    }
                }

                // Flush a held server → guest chunk once the guest channel has
                // capacity, while keeping the guest → server arm active.
                permit = to_smoltcp.reserve(), if pending_to_guest.is_some() => {
                    let Ok(permit) = permit else {
                        // Channel closed — poll loop dropped the receiver.
                        break;
                    };
                    if let Some(data) = pending_to_guest.take() {
                        permit.send(data);
                        // Wake the poll thread so it writes data to the
                        // smoltcp socket.
                        shared.proxy_wake.wake();
                    }
                }

                // Server → guest: no substitution — server never sends placeholders.
                // Pause reads while a chunk is pending so backpressure propagates
                // to the upstream TCP socket without stalling guest → server.
                result = server_rx.read(&mut server_buf), if pending_to_guest.is_none() => {
                    match result {
                        Ok(0) => break, // Server closed connection.
                        Ok(n) => {
                            upstream_response_started = true;
                            if let Some(handler) = secrets_handler.as_mut() {
                                handler.observe_upstream(&server_buf[..n]);
                            }

                            // A server-first byte means this is not an HTTP CONNECT
                            // tunnel to a proxy. Keep relaying normally afterward.
                            late_connect_state = None;
                            let data = Bytes::copy_from_slice(&server_buf[..n]);
                            match to_smoltcp.try_send(data) {
                                Ok(()) => {
                                    // Wake the poll thread so it writes data to the
                                    // smoltcp socket.
                                    shared.proxy_wake.wake();
                                }
                                Err(mpsc::error::TrySendError::Full(data)) => {
                                    pending_to_guest = Some(data);
                                }
                                Err(mpsc::error::TrySendError::Closed(_)) => {
                                    // Channel closed — poll loop dropped the receiver.
                                    break;
                                }
                            }
                        }
                        Err(e) => {
                            tracing::debug!(dst = %connect_dst, error = %e, "read from server failed");
                            break;
                        }
                    }
                }
            }
        }

        if let Some((tls_state, bytes)) = late_connect_handoff {
            let proxy_stream = server_rx
                .reunite(server_tx)
                .map_err(|_| io::Error::other("failed to reunite proxy stream halves"))?;
            return handle_connect_tunnel(
                guest_dst,
                connect_target,
                bytes,
                from_smoltcp,
                to_smoltcp,
                shared,
                network_policy,
                tls_state,
                strict,
                proxy_connect,
                outbound_proxy,
                Some(proxy_stream),
                dns_forwarder.clone(),
            )
            .await;
        }

        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Spawn a TCP proxy task for a newly established connection.
///
/// `guest_dst` is what the guest dialed — the address policy rules match
/// against. `connect_dst` is the host-side address tokio actually dials.
///
/// `proxy_connect` is updated before the task exits so the connection
/// tracker can decide between FIN (clean close) and RST (upstream
/// connect failure).
#[allow(clippy::too_many_arguments)]
pub fn spawn_tcp_proxy(
    handle: &tokio::runtime::Handle,
    guest_dst: SocketAddr,
    connect_dst: SocketAddr,
    from_smoltcp: mpsc::Receiver<Bytes>,
    to_smoltcp: mpsc::Sender<Bytes>,
    shared: Arc<SharedState>,
    network_policy: Arc<NetworkPolicy>,
    secrets: Arc<SecretsConfig>,
    tls_state: Option<Arc<TlsState>>,
    strict: bool,
    proxy_connect: Arc<ProxyConnectState>,
    outbound_proxy: Option<Arc<ResolvedOutboundProxy>>,
) {
    // This public low-level helper has no DNS configuration. Preserve its
    // existing behavior; the network engine supplies its actual forwarder.
    let (_sender, dns_forwarder) = tokio::sync::watch::channel(None);
    let proxy = TcpProxy::new(
        None,
        guest_dst,
        UpstreamTcpTarget::direct(connect_dst),
        from_smoltcp,
        to_smoltcp,
        shared,
        network_policy,
        SecretsHandle::from_snapshot(secrets),
        tls_state,
        strict,
        proxy_connect,
        outbound_proxy,
        dns_forwarder,
    );

    handle.spawn(proxy.run());
}

fn first_flight_is_opaque(sni: Option<&str>, initial_buf: &[u8]) -> bool {
    sni.is_some()
        || initial_buf.is_empty()
        || initial_buf.first() == Some(&0x16)
        || (!is_http2_preface_prefix(initial_buf)
            && (!looks_like_http_request_prefix(initial_buf)
                || first_line_is_not_http_request(initial_buf)))
}

/// Forward an HTTP CONNECT tunnel: dial the proxy, splice the handshake,
/// then hand the established stream to [`TlsProxy`] for TLS MITM.
///
/// `guest_dst` is what the guest dialed; `proxy_target` contains the rewritten
/// loopback address the gateway actually connects to and its optional fallback.
#[allow(clippy::too_many_arguments)]
async fn handle_connect_tunnel(
    guest_dst: SocketAddr,
    proxy_target: UpstreamTcpTarget,
    initial_buf: Vec<u8>,
    mut from_smoltcp: mpsc::Receiver<Bytes>,
    to_smoltcp: mpsc::Sender<Bytes>,
    shared: Arc<SharedState>,
    network_policy: Arc<NetworkPolicy>,
    tls_state: Arc<TlsState>,
    strict: bool,
    proxy_connect: Arc<ProxyConnectState>,
    outbound_proxy: Option<Arc<ResolvedOutboundProxy>>,
    preconnected_proxy: Option<TcpStream>,
    dns_forwarder: DnsForwarderHandle,
) -> io::Result<()> {
    let connect_req =
        parse_connect_request(buffer_connect_request(initial_buf, &mut from_smoltcp).await?)?;

    let tunnel_dst = connect_req.target.guest_dst(guest_dst, &shared);
    let authority = connect_req.target.expected_sni.as_deref().filter(|_| {
        tunnel_dst.ip().is_unspecified() && connect_req.target.host.parse::<IpAddr>().is_err()
    });
    proxy_connect.record_tunnel_destination(tunnel_dst, authority, &shared);
    if let Some(host) = connect_req.target.expected_sni.as_deref() {
        proxy_connect.record_hostname(host);
    }
    let (network_policy, strict) = proxy_connect.current_enforcement(&network_policy, strict);
    let (denied, _) =
        connection_denied_with_policy(&proxy_connect, &network_policy, tunnel_dst, &shared);
    if denied {
        return Ok(());
    }

    let connect_headers =
        match sanitize_connect_headers(connect_req.header_bytes(), &tls_state.secrets.load()) {
            Ok(headers) => headers,
            Err(action) => {
                if matches!(action, SecretViolationAction::BlockAndTerminate) {
                    shared.trigger_termination();
                }
                return Ok(());
            }
        };

    // Dial the proxy and forward the CONNECT request so it opens the tunnel.
    let mut proxy_stream = match preconnected_proxy {
        Some(stream) => stream,
        None => {
            proxy_target
                .connect(&proxy_connect, &shared, outbound_proxy.as_deref())
                .await?
        }
    };

    if !connect_req.target.is_intercepted(&tls_state) {
        let tunnel_dst = connect_req.target.guest_dst(guest_dst, &shared);
        if strict
            && let Some(expected_sni) = connect_req.target.expected_sni.as_deref()
            && network_policy.allows_egress_via_hostname(
                tunnel_dst,
                Protocol::Tcp,
                &shared,
                proxy_connect.policy_source(tunnel_dst, Some(expected_sni)),
            )
        {
            tracing::debug!(
                sni = %expected_sni,
                dst = %tunnel_dst,
                "CONNECT tunnel denied by strict hostname policy",
            );
            proxy_connect.mark_policy_denied();
            shared.proxy_wake.wake();
            return Ok(());
        }
        proxy_stream.write_all(&connect_headers).await?;
        proxy_stream.flush().await?;
        let (proxy_resp, header_end) = read_connect_response_headers(&mut proxy_stream).await?;
        if to_smoltcp
            .send(Bytes::copy_from_slice(&proxy_resp[..header_end]))
            .await
            .is_err()
        {
            return Ok(());
        }
        if !proxy_resp[header_end..].is_empty()
            && to_smoltcp
                .send(Bytes::copy_from_slice(&proxy_resp[header_end..]))
                .await
                .is_err()
        {
            return Ok(());
        }
        shared.proxy_wake.wake();
        if !connect_response_is_success(&proxy_resp[..header_end]) {
            proxy_connect.mark_connected();
            return Ok(());
        }
        if !connect_req.post_header_bytes().is_empty() {
            proxy_stream
                .write_all(connect_req.post_header_bytes())
                .await?;
        }
        proxy_stream.flush().await?;
        proxy_connect.mark_connected();
        return relay_connected_stream(proxy_stream, from_smoltcp, to_smoltcp, shared).await;
    }

    proxy_stream.write_all(&connect_headers).await?;
    proxy_stream.flush().await?;

    let (proxy_resp, header_end) = read_connect_response_headers(&mut proxy_stream).await?;
    if !connect_response_is_success(&proxy_resp[..header_end]) {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "proxy rejected CONNECT",
        ));
    }
    if !proxy_resp[header_end..].is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "proxy sent unexpected bytes after CONNECT response headers",
        ));
    }
    proxy_connect.mark_connected();

    if to_smoltcp
        .send(Bytes::copy_from_slice(&proxy_resp[..header_end]))
        .await
        .is_err()
    {
        return Ok(());
    }
    shared.proxy_wake.wake();

    let tls_seed = connect_req.post_header_bytes().to_vec();
    let expected_sni = connect_req.target.expected_sni.clone();

    TlsProxy::new(
        Some(proxy_stream),
        tunnel_dst,
        proxy_target,
        from_smoltcp,
        to_smoltcp,
        shared,
        tls_state,
        network_policy,
        strict,
        proxy_connect,
        // The outbound proxy was already applied to the supplied stream.
        None,
        dns_forwarder,
    )
    .with_expected_sni(expected_sni)
    .with_initial_buf(tls_seed)
    .try_run()
    .await
}

/// Relay an established TCP stream without inspecting or substituting bytes.
async fn relay_connected_stream(
    stream: TcpStream,
    mut from_smoltcp: mpsc::Receiver<Bytes>,
    to_smoltcp: mpsc::Sender<Bytes>,
    shared: Arc<SharedState>,
) -> io::Result<()> {
    let (mut server_rx, mut server_tx) = stream.into_split();
    let mut server_buf = vec![0u8; SERVER_READ_BUF_SIZE];

    let mut guest_eof = false;
    loop {
        tokio::select! {
            data = from_smoltcp.recv(), if !guest_eof => {
                match data {
                    Some(bytes) => {
                        server_tx.write_all(&bytes).await?;
                        server_tx.flush().await?;
                    }
                    // Guest half-closed (FIN): stop sending upstream but
                    // keep relaying server → guest until the server closes.
                    None => {
                        guest_eof = true;
                        if server_tx.shutdown().await.is_err() {
                            break;
                        }
                    }
                }
            }
            result = server_rx.read(&mut server_buf) => {
                match result {
                    Ok(0) => break,
                    Ok(n) => {
                        if to_smoltcp
                            .send(Bytes::copy_from_slice(&server_buf[..n]))
                            .await
                            .is_err()
                        {
                            break;
                        }
                        shared.proxy_wake.wake();
                    }
                    Err(e) => return Err(e),
                }
            }
        }
    }

    Ok(())
}

async fn buffer_connect_request(
    mut buf: Vec<u8>,
    from_smoltcp: &mut mpsc::Receiver<Bytes>,
) -> io::Result<Vec<u8>> {
    let timeout_fut = tokio::time::sleep(PEEK_BUDGET);
    tokio::pin!(timeout_fut);

    loop {
        if !could_be_connect_request(&buf) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed CONNECT request prefix",
            ));
        }
        if headers_end(&buf).is_some() {
            return Ok(buf);
        }
        if buf.len() >= PEEK_BUF_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "CONNECT request headers too large",
            ));
        }

        tokio::select! {
            biased;
            _ = &mut timeout_fut => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out waiting for complete CONNECT request headers",
                ));
            }
            data = from_smoltcp.recv() => match data {
                Some(bytes) => {
                    buf.extend_from_slice(&bytes);
                }
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "channel closed before complete CONNECT request headers",
                    ));
                }
            }
        }
    }
}

async fn read_connect_response_headers(stream: &mut TcpStream) -> io::Result<(Vec<u8>, usize)> {
    tokio::time::timeout(PEEK_BUDGET, async {
        let mut proxy_resp = Vec::with_capacity(256);
        let mut buf = [0u8; 4096];
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "proxy closed before sending CONNECT response",
                ));
            }
            proxy_resp.extend_from_slice(&buf[..n]);
            if let Some(end) = headers_end(&proxy_resp) {
                return Ok((proxy_resp, end));
            }
            if proxy_resp.len() > CONNECT_RESP_LIMIT {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "proxy CONNECT response too large",
                ));
            }
        }
    })
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "timed out waiting for proxy CONNECT response",
        )
    })?
}

fn sanitize_connect_headers<'a>(
    header_bytes: &'a [u8],
    secrets: &SecretsConfig,
) -> Result<Cow<'a, [u8]>, SecretViolationAction> {
    if secrets.secrets.is_empty() {
        return Ok(Cow::Borrowed(header_bytes));
    }

    let mut handler = SecretsHandler::new_plain_http_untrusted_metadata(secrets);
    handler.substitute(header_bytes)
}

/// Returns the byte offset just past the `\r\n\r\n` header terminator, or `None`.
fn headers_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

fn could_be_connect_request(buf: &[u8]) -> bool {
    const PREFIX: &[u8] = b"CONNECT ";
    if buf.is_empty() {
        return false;
    }
    let n = buf.len().min(PREFIX.len());
    buf[..n].eq_ignore_ascii_case(&PREFIX[..n])
}

fn parse_connect_request(bytes: Vec<u8>) -> io::Result<ConnectRequest> {
    let header_end = headers_end(&bytes).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "incomplete CONNECT request headers",
        )
    })?;
    let target = {
        let request_line = bytes[..header_end]
            .split(|&b| b == b'\n')
            .next()
            .unwrap_or(&[]);
        let request_line = std::str::from_utf8(request_line)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "CONNECT line is not UTF-8"))?
            .trim_end_matches('\r');
        let mut parts = request_line.split_ascii_whitespace();
        let method = parts.next().unwrap_or_default();
        let authority = parts.next().unwrap_or_default();
        let version = parts.next().unwrap_or_default();
        if !method.eq_ignore_ascii_case("CONNECT")
            || authority.is_empty()
            || !is_http_version(version)
            || parts.next().is_some()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed CONNECT request line",
            ));
        }
        parse_connect_target(authority)?
    };

    Ok(ConnectRequest {
        bytes,
        header_end,
        target,
    })
}

fn parse_connect_target(authority: &str) -> io::Result<ConnectTarget> {
    let authority = authority.trim();
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, rest) = rest.split_once(']').ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed CONNECT IPv6 authority",
            )
        })?;
        let port = rest.strip_prefix(':').ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "CONNECT authority missing port")
        })?;
        (host, port)
    } else {
        let (host, port) = authority.rsplit_once(':').ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "CONNECT authority missing port")
        })?;
        if host.contains(':') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "CONNECT IPv6 authority must be bracketed",
            ));
        }
        (host, port)
    };
    let host = strip_fqdn_dot(host.trim()).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "CONNECT hostname has multiple trailing dots",
        )
    })?;
    if host.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "CONNECT authority missing host",
        ));
    }
    let port = port
        .parse::<u16>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid CONNECT port"))?;
    let expected_sni = host
        .parse::<IpAddr>()
        .is_err()
        .then(|| host.to_ascii_lowercase());

    Ok(ConnectTarget {
        host: host.to_ascii_lowercase(),
        port,
        expected_sni,
    })
}

fn is_http_version(version: &str) -> bool {
    let Some(version) = version.strip_prefix("HTTP/") else {
        return false;
    };
    let Some((major, minor)) = version.split_once('.') else {
        return false;
    };
    !major.is_empty()
        && !minor.is_empty()
        && major.bytes().all(|b| b.is_ascii_digit())
        && minor.bytes().all(|b| b.is_ascii_digit())
}

fn connect_response_is_success(headers: &[u8]) -> bool {
    let Some(status_line) = headers.split(|&b| b == b'\n').next() else {
        return false;
    };
    let Ok(status_line) = std::str::from_utf8(status_line) else {
        return false;
    };
    let mut parts = status_line.trim_end_matches('\r').split_ascii_whitespace();
    let version = parts.next().unwrap_or_default();
    let status = parts.next().unwrap_or_default();
    is_http_version(version)
        && status.len() == 3
        && status
            .parse::<u16>()
            .is_ok_and(|code| (200..300).contains(&code))
}

/// Close a denied TCP connection, answering HTTP clients with 403.
///
/// TLS first-flights stay silent: injecting plaintext HTTP into a TLS
/// stream is worse than a reset, and intercepted HTTPS is handled by
/// [`crate::engine::tls::proxy`].
pub(crate) async fn deny_http_or_close(
    guest_dst: SocketAddr,
    sni: Option<&str>,
    initial_buf: &[u8],
    to_smoltcp: mpsc::Sender<Bytes>,
    shared: &SharedState,
    proxy_connect: &ProxyConnectState,
) -> io::Result<()> {
    // Reply only once a complete HTTP/1.x request line identifies the protocol.
    let answer = shared.http_deny_response_enabled() && first_flight_is_http(initial_buf);
    if answer {
        let host = denied_host_label(sni, initial_buf, guest_dst);
        let _ = to_smoltcp
            .send(Bytes::from(shared.network_denial_response(&host)))
            .await;
        shared.proxy_wake.wake();
    }
    proxy_connect.mark_policy_denied();
    shared.proxy_wake.wake();
    Ok(())
}

fn first_flight_is_http(buf: &[u8]) -> bool {
    classify_http_request(buf) == Some(true)
}

fn denied_host_label(sni: Option<&str>, buf: &[u8], guest_dst: SocketAddr) -> String {
    if let Some(name) = sni.filter(|name| !name.is_empty()) {
        return name.to_string();
    }
    if let Some(host) = extract_http_host(buf) {
        return host;
    }
    guest_dst.ip().to_string()
}

/// Extract the `Host:` header value from an already-buffered HTTP header block.
///
/// Returns `None` if:
/// - The first byte is `0x16` (TLS — not HTTP)
/// - The buffer does not yet contain `\r\n\r\n` (headers incomplete)
/// - No `Host:` header is present
///
/// Lowercases the host and strips a port and one root dot. Keep malformed
/// suffixes visible so the request still goes through authority validation.
fn extract_http_host(buf: &[u8]) -> Option<String> {
    if buf.first() == Some(&0x16) {
        return None;
    }
    // Size the header pool to the buffer rather than a fixed array: a header
    // line is at least four bytes (`a:\r\n`), so `len / 4` always covers the
    // real header count, and `httparse` never reports `TooManyHeaders` (which
    // would make a request with many headers look hostless). The first flight
    // is capped at PEEK_BUF_SIZE, so this stays bounded.
    let mut headers = vec![httparse::EMPTY_HEADER; (buf.len() / 4).max(16)];
    let mut req = httparse::Request::new(&mut headers);
    req.parse(buf).ok()?;
    req.headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("host"))
        .and_then(|h| std::str::from_utf8(h.value).ok())
        .and_then(|v| {
            let raw = v.trim();
            let Some(authority) = strip_fqdn_dot(raw) else {
                return Some(raw.to_ascii_lowercase());
            };

            if let Some(rest) = authority.strip_prefix('[') {
                let (ipv6, after) = rest.split_once(']')?;

                if after.is_empty()
                    || after
                        .strip_prefix(':')
                        .is_some_and(|port| port.parse::<u16>().is_ok())
                {
                    return Some(strip_fqdn_dot(ipv6).unwrap_or(ipv6).to_ascii_lowercase());
                }

                return None;
            }

            let host = match authority.rsplit_once(':') {
                Some((host, port)) if !host.contains(':') && port.parse::<u16>().is_ok() => {
                    strip_fqdn_dot(host).unwrap_or(host)
                }
                _ => authority,
            };

            Some(host.to_ascii_lowercase())
        })
        .filter(|h| !h.is_empty())
}

/// Finish classifying the guest's first flight after the upstream socket is
/// open, returning the (possibly extended) first-flight buffer and whether it
/// is a TLS record.
///
/// `buf` carries whatever a pre-connect domain-rule peek already captured; when
/// it is non-empty the TLS/plain decision is already settled and only header
/// top-up runs. `want_headers` is set when at least one secret can be
/// substituted over plain HTTP (`SecretsConfig::has_plain_http_candidates`); it
/// makes the peek keep reading a non-TLS flight until `\r\n\r\n` so
/// [`extract_http_host`] sees a complete header block.
///
/// Crucially, this relays server→guest while it waits. Server-first protocols
/// (SSH, SMTP, databases) send nothing until they have seen the server's
/// banner; draining the server side here lets the banner reach the guest
/// immediately, so the guest's eventual first flight — not a 5s timeout — is
/// what ends the peek.
#[allow(clippy::too_many_arguments)]
async fn classify_first_flight(
    mut buf: Vec<u8>,
    from_smoltcp: &mut mpsc::Receiver<Bytes>,
    server_rx: &mut tokio::net::tcp::OwnedReadHalf,
    to_smoltcp: &mpsc::Sender<Bytes>,
    shared: &SharedState,
    want_headers: bool,
    max: usize,
    budget: Duration,
) -> io::Result<FirstFlight> {
    let mut upstream_response_started = false;
    let mut server_buf = vec![0u8; SERVER_READ_BUF_SIZE];
    let timeout_fut = tokio::time::sleep(budget);
    tokio::pin!(timeout_fut);

    loop {
        // Stop as soon as the protocol class is known and — for plain-HTTP
        // candidates — a full header block has arrived. Bail the moment a
        // non-TLS flight stops looking like an HTTP request so non-HTTP
        // protocols (SSH, Postgres) aren't withheld from upstream for the
        // whole budget while we wait for a `\r\n\r\n` that never comes.
        if !buf.is_empty() {
            let is_tls = buf.first() == Some(&0x16);
            let not_http = !is_tls
                && (!looks_like_http_request_prefix(&buf) || first_line_is_not_http_request(&buf));
            let done = !want_headers
                || is_tls
                || not_http
                || buf.len() >= max
                || buf.windows(4).any(|w| w == b"\r\n\r\n");
            if done {
                break;
            }
        }

        tokio::select! {
            biased;
            _ = &mut timeout_fut => {
                break;
            }
            // Guest → buffer (not forwarded here; the caller replays it once the
            // handler is built, so substitution applies to the first flight too).
            guest = from_smoltcp.recv() => match guest {
                Some(bytes) => buf.extend_from_slice(&bytes),
                None => {
                    break;
                }
            },
            // Server → guest: relay immediately so a server-first banner is never
            // held hostage by the peek.
            server = server_rx.read(&mut server_buf) => match server {
                Ok(0) => {
                    break;
                }
                Ok(n) => {
                    let data = Bytes::copy_from_slice(&server_buf[..n]);
                    if to_smoltcp.send(data).await.is_err() {
                        break;
                    }
                    upstream_response_started = true;
                    shared.proxy_wake.wake();
                }
                Err(e) => return Err(e),
            },
        }
    }

    Ok(FirstFlight {
        is_tls: buf.first() == Some(&0x16),
        bytes: buf,
        upstream_response_started,
    })
}

/// Buffer a denied plaintext first flight through its HTTP headers, or until
/// the shared peek budget/cap is exhausted.
///
/// Unlike [`peek_for_sni`], this does not return on the first non-TLS chunk:
/// a request method may be split across chunks (`GE` then `T / ...`). It stops
/// once the headers are complete so the denial can include the Host header,
/// or immediately for a conclusively non-HTTP prefix. No upstream connection
/// exists on this path.
pub(crate) async fn peek_for_http_request(
    rx: &mut mpsc::Receiver<Bytes>,
    mut buf: Vec<u8>,
    max: usize,
    budget: Duration,
) -> Vec<u8> {
    buf.truncate(max);
    let timeout_fut = tokio::time::sleep(budget);
    tokio::pin!(timeout_fut);

    while buf.len() < max {
        match classify_http_request(&buf) {
            Some(false) => break,
            Some(true) => {
                let mut request = buf.as_slice();
                while let Some(rest) = request.strip_prefix(b"\r\n") {
                    request = rest;
                }
                if request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                    break;
                }
            }
            None => {}
        }
        tokio::select! {
            biased;
            _ = &mut timeout_fut => break,
            data = rx.recv() => match data {
                Some(bytes) => {
                    let remaining = max - buf.len();
                    buf.extend_from_slice(&bytes[..bytes.len().min(remaining)]);
                }
                None => break,
            }
        }
    }
    buf
}

/// Buffer the first flight until SNI can be extracted, or until one
/// of the bail-out conditions hits (channel close, buffer cap,
/// timeout). Never errors; non-TLS / slow / malformed input all
/// fall through to `None`.
///
/// On hit, the SNI is canonicalized (lowercase + trim trailing dot)
/// for byte-equal matching against rule destinations. The returned
/// buffer must be replayed verbatim to upstream before the caller
/// starts its relay loop.
pub(crate) async fn peek_for_sni(
    rx: &mut mpsc::Receiver<Bytes>,
    max: usize,
    budget: Duration,
) -> (Vec<u8>, Option<String>) {
    let mut buf = Vec::with_capacity(PEEK_BUF_SIZE.min(8192));
    let timeout_fut = tokio::time::sleep(budget);
    tokio::pin!(timeout_fut);

    let raw_sni = loop {
        tokio::select! {
            biased;
            _ = &mut timeout_fut => break None,
            data = rx.recv() => {
                match data {
                    Some(bytes) => {
                        buf.extend_from_slice(&bytes);
                        // First byte of a TLS record is the ContentType;
                        // 0x16 is handshake. Anything else can't be a
                        // ClientHello, so don't burn the full budget on
                        // plain HTTP / SSH / etc.
                        if buf.first() != Some(&0x16) {
                            break None;
                        }
                        if let Some(name) = sni::extract_sni(&buf) {
                            break Some(name);
                        }
                        if buf.len() >= max {
                            break None;
                        }
                    }
                    None => break None,
                }
            }
        }
    };

    (buf, raw_sni)
}

/// Check newly discovered names before forwarding their bytes upstream.
fn connection_denied(
    state: &ProxyConnectState,
    initial: &Arc<NetworkPolicy>,
    destination: SocketAddr,
    shared: &SharedState,
) -> (bool, Option<u64>) {
    let Some(handle) = state.policy_handle() else {
        return (false, None);
    };
    let snapshot = handle.load_snapshot();
    let _ = initial;
    let (denied, _) = connection_denied_with_policy(state, &snapshot.policy, destination, shared);
    (denied, Some(snapshot.generation))
}

fn connection_denied_with_policy(
    state: &ProxyConnectState,
    policy: &NetworkPolicy,
    destination: SocketAddr,
    shared: &SharedState,
) -> (bool, ()) {
    if state.policy_handle().is_none() {
        return (false, ());
    }
    let source = state.policy_source(destination, state.hostname());
    let denied = |policy: &NetworkPolicy| {
        policy.evaluate_egress_with_source(destination, Protocol::Tcp, shared, source)
            == EgressEvaluation::Deny
    };
    if !denied(policy) && !state.platform_policy().is_some_and(denied) {
        return (false, ());
    }
    state.mark_policy_denied();
    shared.proxy_wake.wake();
    (true, ())
}

/// Record TLS SNI from a bounded first flight. Plain HTTP keeps its DNS-based admission identity.
fn name_from_first_flight(
    first_flight: &mut Option<Vec<u8>>,
    bytes: &[u8],
    proxy_connect: &ProxyConnectState,
) {
    let Some(flight) = first_flight.as_mut() else {
        return;
    };
    let remaining = PEEK_BUF_SIZE.saturating_sub(flight.len());
    flight.extend_from_slice(&bytes[..remaining.min(bytes.len())]);
    if flight.is_empty() {
        return;
    }

    if flight.first() != Some(&0x16) {
        *first_flight = None;
        return;
    }

    match sni::peek_client_hello(flight) {
        Some(hello) => {
            if let Some(name) = hello.server_name {
                proxy_connect.record_hostname(&name);
            }
            *first_flight = None;
        }
        None if flight.len() >= PEEK_BUF_SIZE => {
            *first_flight = None;
        }
        None => {}
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Synthetic TLS ClientHello carrying SNI `example.com`. Bytes
    /// borrowed from `tls::sni` test fixtures so the parser sees a
    /// well-formed record.
    fn synthetic_client_hello(sni: &str) -> Vec<u8> {
        // Minimal but valid TLS 1.2 ClientHello with one SNI entry.
        // Layout: record header (5) + handshake header (4) + body.
        let host_bytes = sni.as_bytes();
        let host_len = host_bytes.len() as u16;
        let server_name_list_len = 3 + host_len; // type(1) + len(2) + host
        let extension_data_len = 2 + server_name_list_len; // list-len(2) + list
        let extensions_total = 4 + extension_data_len; // type(2) + len(2) + data

        let mut body = Vec::new();
        // Client version
        body.extend_from_slice(&[0x03, 0x03]);
        // Random (32 bytes)
        body.extend_from_slice(&[0u8; 32]);
        // Session id length + (empty)
        body.push(0);
        // Cipher suites length + one cipher
        body.extend_from_slice(&[0x00, 0x02, 0x00, 0x2f]);
        // Compression methods length + null
        body.extend_from_slice(&[0x01, 0x00]);
        // Extensions length
        body.extend_from_slice(&extensions_total.to_be_bytes());
        // SNI extension: type 0x0000
        body.extend_from_slice(&[0x00, 0x00]);
        body.extend_from_slice(&extension_data_len.to_be_bytes());
        body.extend_from_slice(&server_name_list_len.to_be_bytes());
        body.push(0x00); // host_name type
        body.extend_from_slice(&host_len.to_be_bytes());
        body.extend_from_slice(host_bytes);

        let handshake_len = body.len() as u32;
        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        hs.extend_from_slice(&handshake_len.to_be_bytes()[1..]); // 24-bit length
        hs.extend_from_slice(&body);

        let record_len = hs.len() as u16;
        let mut record = Vec::new();
        record.extend_from_slice(&[0x16, 0x03, 0x01]); // Handshake, TLS 1.0
        record.extend_from_slice(&record_len.to_be_bytes());
        record.extend_from_slice(&hs);

        record
    }

    #[tokio::test]
    async fn connect_upstream_dials_target_directly_without_outbound_proxy() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 5];
            sock.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello");
        });

        let shared = SharedState::new(4);
        let proxy_connect = ProxyConnectState::new();
        let mut stream = UpstreamTcpTarget::direct(addr)
            .connect(&proxy_connect, &shared, None)
            .await
            .unwrap();
        stream.write_all(b"hello").await.unwrap();

        accept.await.unwrap();
        assert!(matches!(
            proxy_connect.status(),
            ProxyConnectStatus::Connected
        ));
    }

    #[tokio::test]
    async fn early_http_connect_dials_proxy_through_configured_socks5_proxy() {
        let _ = rustls::crypto::ring::default_provider().install_default();

        // This is the HTTP proxy the guest originally dialed. It is never
        // contacted directly; the SOCKS5 request below must carry this address.
        let http_proxy_addr: SocketAddr = "93.184.216.34:3128".parse().unwrap();
        let socks_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let outbound_proxy = ResolvedOutboundProxy::Socks5 {
            address: socks_listener.local_addr().unwrap(),
            credentials: None,
        };
        let socks_task = tokio::spawn(async move {
            let (mut client, _) = socks_listener.accept().await.unwrap();

            let mut greeting = [0u8; 3];
            client.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [0x05, 0x01, 0x00]);
            client.write_all(&[0x05, 0x00]).await.unwrap();

            let mut socks_request = [0u8; 10];
            client.read_exact(&mut socks_request).await.unwrap();
            assert_eq!(socks_request[0..4], [0x05, 0x01, 0x00, 0x01]);
            assert_eq!(&socks_request[4..8], &[93, 184, 216, 34]);
            assert_eq!(
                u16::from_be_bytes([socks_request[8], socks_request[9]]),
                3128
            );
            client
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();

            let expected_connect =
                b"CONNECT example.com:80 HTTP/1.1\r\nHost: example.com:80\r\n\r\n";
            let mut connect_request = vec![0u8; expected_connect.len()];
            client.read_exact(&mut connect_request).await.unwrap();
            assert_eq!(&connect_request, expected_connect);
            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
        });

        let connect_request =
            b"CONNECT example.com:80 HTTP/1.1\r\nHost: example.com:80\r\n\r\n".to_vec();
        let (from_tx, from_rx) = mpsc::channel(1);
        let (to_tx, mut to_rx) = mpsc::channel(1);
        drop(from_tx);

        let tls_state = Arc::new(
            TlsState::new(
                microsandbox_types::TlsConfig::default(),
                crate::secrets::handle::SecretsHandle::new(SecretsConfig::default()),
            )
            .unwrap(),
        );
        let proxy_connect = Arc::new(ProxyConnectState::new());

        // The proxy resolves example.com. Its address has no DNS binding in
        // the sandbox, and the policy explicitly allows the CONNECT authority.
        let policy = NetworkPolicy::builder()
            .default_deny()
            .egress(|e| e.port(3128).allow_public())
            .egress(|e| e.port(80).allow_domains(["example.com"]))
            .build()
            .unwrap();
        proxy_connect.follow_policy(
            crate::policy::NetworkPolicyHandle::new(policy.clone()),
            None,
        );
        handle_connect_tunnel(
            http_proxy_addr,
            UpstreamTcpTarget::direct(http_proxy_addr),
            connect_request,
            from_rx,
            to_tx,
            Arc::new(SharedState::new(4)),
            Arc::new(policy),
            tls_state,
            false,
            proxy_connect.clone(),
            Some(Arc::new(outbound_proxy)),
            None,
            tokio::sync::watch::channel(None).1,
        )
        .await
        .unwrap();

        let response = to_rx.recv().await.unwrap();
        assert_eq!(
            &response[..],
            b"HTTP/1.1 200 Connection Established\r\n\r\n"
        );
        socks_task.await.unwrap();
        assert!(matches!(
            proxy_connect.status(),
            ProxyConnectStatus::Connected
        ));
    }

    #[test]
    fn plain_http_keeps_dns_as_its_connection_identity() {
        let state = ProxyConnectState::new();
        let mut flight = Some(Vec::new());
        name_from_first_flight(
            &mut flight,
            b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
            &state,
        );
        assert!(state.hostname().is_none());
    }

    #[test]
    fn could_be_connect_request_matches_split_prefixes_only() {
        assert!(could_be_connect_request(b"C"));
        assert!(could_be_connect_request(b"connect "));
        assert!(could_be_connect_request(b"CONNECT example.com:443"));
        assert!(!could_be_connect_request(b"CLIENT"));
        assert!(!could_be_connect_request(b"GET / HTTP/1.1\r\n"));
    }

    #[test]
    fn first_flight_http_accepts_partial_and_complete_http() {
        assert!(!first_flight_is_http(b"GET /index.html"));
        assert!(first_flight_is_http(b"GET /x HTTP/1.1\r\nHost: a\r\n"));
        assert!(first_flight_is_http(b"\r\nGET /x HTTP/1.0\r\n"));
        // HTTP/2 must never receive an HTTP/1.1 response.
        assert!(!first_flight_is_http(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"));
        // A complete line is judged by its version, so custom methods pass.
        assert!(first_flight_is_http(b"QUERY /x HTTP/1.1\r\n"));
    }

    #[test]
    fn first_flight_http_rejects_split_non_http_banners() {
        assert!(!first_flight_is_http(b""));
        assert!(!first_flight_is_http(&synthetic_client_hello(
            "example.com"
        )));
        assert!(!first_flight_is_http(b"GE"));
        assert!(!first_flight_is_http(b"PRI"));
        // Split before its first CRLF, an SSH banner or SMTP greeting is a
        // valid ASCII token but no HTTP method.
        assert!(!first_flight_is_http(b"SSH-2.0-OpenSSH_9.9"));
        assert!(!first_flight_is_http(b"EHLO mail.example.com"));
        assert!(!first_flight_is_http(b"QUERY /x"));
    }

    #[tokio::test]
    async fn buffer_connect_request_reads_split_headers() {
        let (tx, mut rx) = mpsc::channel(4);
        tx.send(Bytes::from_static(b"NECT example.com:443 HTTP/1.1\r\n"))
            .await
            .unwrap();
        tx.send(Bytes::from_static(b"Host: example.com\r\n\r\n"))
            .await
            .unwrap();
        drop(tx);

        let buffered = buffer_connect_request(b"CON".to_vec(), &mut rx)
            .await
            .unwrap();
        let parsed = parse_connect_request(buffered).unwrap();

        assert_eq!(parsed.target.host, "example.com");
        assert_eq!(parsed.target.port, 443);
        assert_eq!(parsed.target.expected_sni.as_deref(), Some("example.com"));
        assert!(parsed.post_header_bytes().is_empty());
    }

    #[test]
    fn parse_connect_request_preserves_post_header_tls_seed() {
        let mut request = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec();
        request.extend_from_slice(b"\x16\x03\x01client-hello");

        let parsed = parse_connect_request(request).unwrap();

        assert_eq!(
            parsed.header_bytes(),
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n"
        );
        assert_eq!(parsed.post_header_bytes(), b"\x16\x03\x01client-hello");
    }

    #[test]
    fn parse_connect_target_requires_authority_port() {
        assert!(parse_connect_target("example.com").is_err());
        assert!(parse_connect_target("2001:db8::1:443").is_err());

        let target = parse_connect_target("[2001:db8::1]:8443").unwrap();
        assert_eq!(target.host, "2001:db8::1");
        assert_eq!(target.port, 8443);
        assert_eq!(target.expected_sni, None);
    }

    #[test]
    fn parse_connect_target_accepts_one_root_dot() {
        let target = parse_connect_target("Example.COM.:443").unwrap();

        assert_eq!(target.host, "example.com");
        assert_eq!(target.expected_sni.as_deref(), Some("example.com"));
        assert!(parse_connect_target("example.com..:443").is_err());
    }

    #[test]
    fn connect_response_success_requires_exact_2xx_status_code() {
        assert!(connect_response_is_success(
            b"HTTP/1.1 200 Connection Established\r\n\r\n"
        ));
        assert!(connect_response_is_success(
            b"HTTP/1.1 204 Connection Established\r\n\r\n"
        ));
        assert!(!connect_response_is_success(b"HTTP/1.1 2000 Weird\r\n\r\n"));
        assert!(!connect_response_is_success(b"HTTP/1.1 199 Nope\r\n\r\n"));
        assert!(!connect_response_is_success(b"NOTHTTP 200 OK\r\n\r\n"));
    }

    #[tokio::test(start_paused = true)]
    async fn peek_for_http_request_joins_a_fragmented_method() {
        let (tx, mut rx) = mpsc::channel(4);
        tx.send(Bytes::from_static(b"GE")).await.unwrap();
        tx.send(Bytes::from_static(b"T / HTTP/1.1\r\nHost: x\r\n\r\n"))
            .await
            .unwrap();
        drop(tx);

        let buf = peek_for_http_request(&mut rx, Vec::new(), PEEK_BUF_SIZE, PEEK_BUDGET).await;
        assert_eq!(buf, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(first_flight_is_http(&buf));
    }

    #[tokio::test(start_paused = true)]
    async fn peek_for_http_request_joins_a_fragmented_non_http_line() {
        let (tx, mut rx) = mpsc::channel(4);
        tx.send(Bytes::from_static(b"EH")).await.unwrap();
        tx.send(Bytes::from_static(b"LO mail.example.com\r\n"))
            .await
            .unwrap();
        drop(tx);

        let buf = peek_for_http_request(&mut rx, Vec::new(), PEEK_BUF_SIZE, PEEK_BUDGET).await;
        assert_eq!(buf, b"EHLO mail.example.com\r\n");
        assert!(!first_flight_is_http(&buf));
    }

    #[tokio::test(start_paused = true)]
    async fn denied_http_peek_preserves_seed_and_split_leading_crlf() {
        let (tx, mut rx) = mpsc::channel(4);
        tx.send(Bytes::from_static(b"\nGE")).await.unwrap();
        tx.send(Bytes::from_static(b"T / HTTP/1.1\r"))
            .await
            .unwrap();
        tx.send(Bytes::from_static(b"\nHost: blocked.example\r\n\r\n"))
            .await
            .unwrap();
        drop(tx);
        let buf = peek_for_http_request(&mut rx, b"\r".to_vec(), PEEK_BUF_SIZE, PEEK_BUDGET).await;
        assert!(first_flight_is_http(&buf));
        assert_eq!(extract_http_host(&buf).as_deref(), Some("blocked.example"));
    }

    #[tokio::test(start_paused = true)]
    async fn denied_http_peek_bounds_incomplete_requests() {
        let (tx, mut rx) = mpsc::channel(1);
        tx.send(Bytes::from_static(b"GET /an-overlong-request"))
            .await
            .unwrap();
        let buf = peek_for_http_request(&mut rx, Vec::new(), 8, PEEK_BUDGET).await;
        assert_eq!(buf.len(), 8);
        assert!(!first_flight_is_http(&buf));
        let buf = peek_for_http_request(
            &mut rx,
            b"GE".to_vec(),
            PEEK_BUF_SIZE,
            Duration::from_millis(1),
        )
        .await;
        assert_eq!(buf, b"GE");
        assert!(!first_flight_is_http(&buf));
    }

    #[tokio::test]
    async fn domain_denial_joins_fragmented_request_without_dialing_upstream() {
        for (enabled, host_header, expected_domain) in [
            (false, "Host: blocked.example\r\n", "blocked.example"),
            (true, "Host: blocked.example\r\n", "blocked.example"),
            (true, "", "127.0.0.1"),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let dst = listener.local_addr().unwrap();
            let shared = Arc::new(shared_with("blocked.example", "127.0.0.1"));
            shared.set_http_config(microsandbox_types::HttpConfig {
                deny_response: enabled,
                deny_response_format: HttpDenyResponseFormat::Json,
                network_deny_message: Some("blocked {host}".into()),
                ..Default::default()
            });
            let policy = Arc::new(NetworkPolicy {
                default_egress: Action::Deny,
                default_ingress: Action::Allow,
                rules: vec![allow_tcp("allowed.example", dst.port())],
            });
            let status = Arc::new(ProxyConnectState::new());
            let (from_tx, from_rx) = mpsc::channel(4);
            let (to_tx, mut to_rx) = mpsc::channel(4);
            from_tx.send(Bytes::from_static(b"GE")).await.unwrap();
            from_tx
                .send(Bytes::from_static(b"T / HTTP/1.1\r\n"))
                .await
                .unwrap();
            from_tx
                .send(Bytes::from(format!("{host_header}\r\n")))
                .await
                .unwrap();
            drop(from_tx);
            TcpProxy::new(
                None,
                dst,
                UpstreamTcpTarget::direct(dst),
                from_rx,
                to_tx,
                shared,
                policy,
                SecretsHandle::new(SecretsConfig::default()),
                None,
                false,
                status.clone(),
                None,
                tokio::sync::watch::channel(None).1,
            )
            .try_run()
            .await
            .unwrap();
            let response = to_rx.recv().await;
            if enabled {
                let response = response.unwrap();
                assert!(response.starts_with(b"HTTP/1.1 403 Forbidden\r\n"));
                let text = std::str::from_utf8(&response).unwrap();
                let (_, body) = text.split_once("\r\n\r\n").unwrap();
                let error: serde_json::Value = serde_json::from_str(body).unwrap();
                assert_eq!(error["code"], "network_policy_denied");
                // Braces are literal; the destination is carried separately.
                assert_eq!(error["message"], "blocked {host}");
                assert_eq!(error["domain"], expected_domain);
            } else {
                assert!(response.is_none(), "disabled responses must close silently");
            }
            assert_eq!(status.status(), ProxyConnectStatus::PolicyDenied);
            assert!(
                tokio::time::timeout(Duration::from_millis(20), listener.accept())
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn peek_for_sni_preserves_the_wire_hostname() {
        let (tx, mut rx) = mpsc::channel(4);
        let hello = synthetic_client_hello("Example.COM.");
        tx.send(Bytes::from(hello.clone())).await.unwrap();
        drop(tx); // close so peek returns even if SNI didn't satisfy

        let (buf, sni) = peek_for_sni(&mut rx, PEEK_BUF_SIZE, PEEK_BUDGET).await;
        assert_eq!(sni.as_deref(), Some("Example.COM."));
        assert_eq!(buf, hello);
    }

    #[tokio::test]
    async fn peek_for_sni_returns_none_on_channel_close_without_data() {
        let (tx, mut rx) = mpsc::channel::<Bytes>(1);
        drop(tx);
        let (buf, sni) = peek_for_sni(&mut rx, PEEK_BUF_SIZE, PEEK_BUDGET).await;
        assert!(buf.is_empty());
        assert_eq!(sni, None);
    }

    #[tokio::test]
    async fn peek_for_sni_returns_none_on_non_tls_data() {
        let (tx, mut rx) = mpsc::channel(4);
        // Plaintext HTTP request; not a TLS record so extract_sni returns None.
        tx.send(Bytes::from_static(
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        ))
        .await
        .unwrap();
        drop(tx);
        let (buf, sni) = peek_for_sni(&mut rx, PEEK_BUF_SIZE, PEEK_BUDGET).await;
        assert!(
            !buf.is_empty(),
            "buffered bytes must be returned for replay"
        );
        assert_eq!(sni, None);
    }

    #[tokio::test]
    async fn peek_for_sni_falls_back_on_timeout() {
        let (tx, mut rx) = mpsc::channel::<Bytes>(1);
        // Hold the sender open but send nothing — peek must time out.
        let (buf, sni) = peek_for_sni(&mut rx, PEEK_BUF_SIZE, Duration::from_millis(50)).await;
        drop(tx);
        assert!(buf.is_empty());
        assert_eq!(sni, None);
    }

    #[tokio::test]
    async fn peek_for_sni_caps_at_max_bytes() {
        let (tx, mut rx) = mpsc::channel(4);
        // First byte 0x16 keeps the peek collecting past the early
        // non-TLS bail. Padding bytes are zero so the SNI parser never
        // matches and the loop drives to the size cap.
        let mut first = vec![0u8; 8192];
        first[0] = 0x16;
        tx.send(Bytes::from(first)).await.unwrap();
        tx.send(Bytes::from(vec![0u8; 8192])).await.unwrap();
        tx.send(Bytes::from(vec![0u8; 8192])).await.unwrap();
        drop(tx);

        let (buf, sni) = peek_for_sni(&mut rx, PEEK_BUF_SIZE, PEEK_BUDGET).await;
        assert_eq!(sni, None, "no SNI in non-TLS data");
        assert!(
            buf.len() >= PEEK_BUF_SIZE,
            "buffer must hit the cap before bail-out: got {}",
            buf.len()
        );
    }

    #[tokio::test]
    async fn peek_for_sni_bails_immediately_on_non_tls_first_byte() {
        let (tx, mut rx) = mpsc::channel(4);
        // Plain HTTP request: first byte 'G' (0x47) — clearly not TLS.
        tx.send(Bytes::from_static(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
            .await
            .unwrap();
        drop(tx);

        // 5-second nominal budget; assert we returned in well under
        // that — the early-bail must not wait for the full window.
        let started = std::time::Instant::now();
        let (buf, sni) = peek_for_sni(&mut rx, PEEK_BUF_SIZE, PEEK_BUDGET).await;
        let elapsed = started.elapsed();
        assert_eq!(sni, None);
        assert!(buf.starts_with(b"GET"));
        assert!(
            elapsed < Duration::from_millis(500),
            "non-TLS bail must be fast: took {elapsed:?}"
        );
    }

    //----------------------------------------------------------------------------------------------
    // peek_for_sni × evaluate_egress_with_source — combined integration tests
    //----------------------------------------------------------------------------------------------

    use std::net::IpAddr;
    use std::time::Duration as StdDuration;

    use crate::netstack::shared::{ResolvedHostnameFamily, SharedState};
    use crate::policy::{Action, Destination, NetworkPolicy, PortRange, Rule};

    const SHARED_FASTLY_IP: &str = "151.101.0.223";

    fn shared_with(host: &str, ip: &str) -> SharedState {
        let shared = SharedState::new(4);
        shared.cache_resolved_hostname(
            host,
            ResolvedHostnameFamily::Ipv4,
            [ip.parse::<IpAddr>().unwrap()],
            StdDuration::from_secs(60),
        );
        shared
    }

    fn allow_https(domain: &str) -> Rule {
        Rule {
            direction: crate::policy::Direction::Egress,
            destination: Destination::Domain(domain.parse().unwrap()),
            protocols: vec![Protocol::Tcp],
            ports: vec![PortRange::single(443)],
            action: Action::Allow,
        }
    }

    fn allow_tcp(domain: &str, port: u16) -> Rule {
        Rule {
            direction: crate::policy::Direction::Egress,
            destination: Destination::Domain(domain.parse().unwrap()),
            protocols: vec![Protocol::Tcp],
            ports: vec![PortRange::single(port)],
            action: Action::Allow,
        }
    }

    /// Over-allow case: cache says IP X is `pypi.org` (allowed); SNI
    /// is `evil.com`. SNI must override the cache and deny.
    #[tokio::test]
    async fn integration_sni_overrides_cache_for_over_allow() {
        let shared = shared_with("pypi.org", SHARED_FASTLY_IP);
        let policy = NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![allow_https("pypi.org")],
        };
        let dst = SocketAddr::new(SHARED_FASTLY_IP.parse().unwrap(), 443);

        let (tx, mut rx) = mpsc::channel(4);
        tx.send(Bytes::from(synthetic_client_hello("evil.com")))
            .await
            .unwrap();
        drop(tx);

        let (initial_buf, sni) = peek_for_sni(&mut rx, PEEK_BUF_SIZE, PEEK_BUDGET).await;
        assert_eq!(sni.as_deref(), Some("evil.com"));
        assert!(!initial_buf.is_empty());

        let source = sni
            .as_deref()
            .map(HostnameSource::Sni)
            .unwrap_or(HostnameSource::CacheOnly);
        let eval = policy.evaluate_egress_with_source(dst, Protocol::Tcp, &shared, source);
        assert_eq!(
            eval,
            EgressEvaluation::Deny,
            "SNI=evil.com must not piggy-back on the cached pypi.org match",
        );
    }

    /// Over-block case: cache says IP X is `ads.example.com` (denied);
    /// SNI is `api.example.com`. SNI must override the cache and allow.
    #[tokio::test]
    async fn integration_sni_overrides_cache_for_over_block() {
        let shared = shared_with("ads.example.com", SHARED_FASTLY_IP);
        let policy = NetworkPolicy {
            default_egress: Action::Allow,
            default_ingress: Action::Allow,
            rules: vec![Rule::deny_egress(Destination::Domain(
                "ads.example.com".parse().unwrap(),
            ))],
        };
        let dst = SocketAddr::new(SHARED_FASTLY_IP.parse().unwrap(), 443);

        let (tx, mut rx) = mpsc::channel(4);
        tx.send(Bytes::from(synthetic_client_hello("api.example.com")))
            .await
            .unwrap();
        drop(tx);

        let (_initial_buf, sni) = peek_for_sni(&mut rx, PEEK_BUF_SIZE, PEEK_BUDGET).await;
        assert_eq!(sni.as_deref(), Some("api.example.com"));

        let source = sni
            .as_deref()
            .map(HostnameSource::Sni)
            .unwrap_or(HostnameSource::CacheOnly);
        let eval = policy.evaluate_egress_with_source(dst, Protocol::Tcp, &shared, source);
        assert_eq!(
            eval,
            EgressEvaluation::Allow,
            "SNI=api.example.com must not be caught by the deny on ads.example.com",
        );
    }

    /// Non-TLS first-flight falls back to `CacheOnly`; the cache
    /// match decides.
    #[tokio::test]
    async fn integration_non_tls_falls_back_to_cache() {
        let shared = shared_with("pypi.org", SHARED_FASTLY_IP);
        let policy = NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![allow_https("pypi.org")],
        };
        let dst = SocketAddr::new(SHARED_FASTLY_IP.parse().unwrap(), 443);

        let (tx, mut rx) = mpsc::channel(4);
        // Plain HTTP request; not a TLS record.
        tx.send(Bytes::from_static(
            b"GET / HTTP/1.1\r\nHost: pypi.org\r\n\r\n",
        ))
        .await
        .unwrap();
        drop(tx);

        let (initial_buf, sni) = peek_for_sni(&mut rx, PEEK_BUF_SIZE, PEEK_BUDGET).await;
        assert_eq!(sni, None, "non-TLS data → no SNI");
        assert!(
            !initial_buf.is_empty(),
            "buffered bytes must survive for replay"
        );

        let source = sni
            .as_deref()
            .map(HostnameSource::Sni)
            .unwrap_or(HostnameSource::CacheOnly);
        let eval = policy.evaluate_egress_with_source(dst, Protocol::Tcp, &shared, source);
        assert_eq!(
            eval,
            EgressEvaluation::Allow,
            "cache-only fallback must still allow the cached hostname's IP",
        );
    }

    /// SNI matches a `DomainSuffix` rule with a cache binding for the
    /// claimed name. Genuine pre-resolved traffic passes.
    #[tokio::test]
    async fn integration_sni_matches_domain_suffix_with_cache_binding() {
        let shared = shared_with("files.pythonhosted.org", SHARED_FASTLY_IP);
        let policy = NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![Rule {
                direction: crate::policy::Direction::Egress,
                destination: Destination::DomainSuffix(".pythonhosted.org".parse().unwrap()),
                protocols: vec![Protocol::Tcp],
                ports: vec![PortRange::single(443)],
                action: Action::Allow,
            }],
        };
        let dst = SocketAddr::new(SHARED_FASTLY_IP.parse().unwrap(), 443);

        let (tx, mut rx) = mpsc::channel(4);
        tx.send(Bytes::from(synthetic_client_hello(
            "files.pythonhosted.org",
        )))
        .await
        .unwrap();
        drop(tx);

        let (_buf, sni) = peek_for_sni(&mut rx, PEEK_BUF_SIZE, PEEK_BUDGET).await;
        let source = sni
            .as_deref()
            .map(HostnameSource::Sni)
            .unwrap_or(HostnameSource::CacheOnly);
        let eval = policy.evaluate_egress_with_source(dst, Protocol::Tcp, &shared, source);
        assert_eq!(eval, EgressEvaluation::Allow);
    }

    /// Spoofed SNI on an IP with no cache binding for any matching
    /// name: byte-equality with the suffix passes, but no DNS lookup
    /// ever tied a `*.pythonhosted.org` name to the destination, so
    /// the AND-check fails and the connection is denied.
    #[tokio::test]
    async fn integration_sni_denies_domain_suffix_without_cache_binding() {
        let shared = SharedState::new(4); // empty cache
        let policy = NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![Rule {
                direction: crate::policy::Direction::Egress,
                destination: Destination::DomainSuffix(".pythonhosted.org".parse().unwrap()),
                protocols: vec![Protocol::Tcp],
                ports: vec![PortRange::single(443)],
                action: Action::Allow,
            }],
        };
        let dst = SocketAddr::new(SHARED_FASTLY_IP.parse().unwrap(), 443);

        let (tx, mut rx) = mpsc::channel(4);
        tx.send(Bytes::from(synthetic_client_hello(
            "files.pythonhosted.org",
        )))
        .await
        .unwrap();
        drop(tx);

        let (_buf, sni) = peek_for_sni(&mut rx, PEEK_BUF_SIZE, PEEK_BUDGET).await;
        let source = sni
            .as_deref()
            .map(HostnameSource::Sni)
            .unwrap_or(HostnameSource::CacheOnly);
        let eval = policy.evaluate_egress_with_source(dst, Protocol::Tcp, &shared, source);
        assert_eq!(eval, EgressEvaluation::Deny);
    }

    // ── extract_http_host ──────────────────────────────────────────────────────

    #[test]
    fn extract_http_host_basic() {
        let buf = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert_eq!(extract_http_host(buf), Some("example.com".into()));
    }

    #[test]
    fn extract_http_host_strips_port() {
        let buf = b"POST /api HTTP/1.1\r\nHost: api.company.com:8080\r\n\r\n";
        assert_eq!(extract_http_host(buf), Some("api.company.com".into()));
    }

    #[test]
    fn extract_http_host_ipv6_bracketed() {
        let buf = b"GET / HTTP/1.1\r\nHost: [2001:db8::1]\r\n\r\n";
        assert_eq!(extract_http_host(buf), Some("2001:db8::1".into()));

        let buf_with_port = b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:80\r\n\r\n";
        assert_eq!(extract_http_host(buf_with_port), Some("2001:db8::1".into()));
    }

    #[test]
    fn extract_http_host_ipv6_substitutes_plain_http_secret() {
        let mut secret = SecretEntry {
            env_var: "KEY".into(),
            value: zeroize::Zeroizing::new("real-secret".into()),
            source: None,
            placeholder: "$KEY".into(),
            allowed_hosts: vec![HostPattern::Exact("2001:db8::1".into())],
            substitution: SecretSubstitution::default(),
            passthrough_hosts: Vec::new(),
            violation_action: None,
            require_tls_identity: false,
        };
        let config = SecretsConfig {
            secrets: vec![secret.clone()],
            passthrough_hosts: None,
            violation_action: SecretViolationAction::Block,
        };
        let shared = SharedState::new(4);
        let guest_ip: IpAddr = "2001:db8::1".parse().unwrap();

        for req in [
            b"GET / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\nHost: [2001:db8::1]\r\n\r\n"
                .as_slice(),
            b"GET / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\nHost: [2001:db8::1]:80\r\n\r\n"
                .as_slice(),
        ] {
            let host = extract_http_host(req).unwrap();
            let mut handler = SecretsHandler::new_plain_http(&config, &host, guest_ip, &shared);
            let out = handler.substitute(req).unwrap();
            assert!(
                String::from_utf8_lossy(out.as_ref()).contains("Authorization: Bearer real-secret")
            );
        }

        secret.allowed_hosts = vec![HostPattern::Exact("192.168.1.10".into())];
        let ipv4_config = SecretsConfig {
            secrets: vec![secret],
            passthrough_hosts: None,
            violation_action: SecretViolationAction::Block,
        };
        let ipv4_req =
            b"GET / HTTP/1.1\r\nAuthorization: Bearer $KEY\r\nHost: 192.168.1.10:8080\r\n\r\n";
        let ipv4_host = extract_http_host(ipv4_req).unwrap();
        let mut ipv4_handler = SecretsHandler::new_plain_http(
            &ipv4_config,
            &ipv4_host,
            "192.168.1.10".parse().unwrap(),
            &shared,
        );
        let ipv4_out = ipv4_handler.substitute(ipv4_req).unwrap();
        assert_eq!(
            ipv4_out.as_ref(),
            b"GET / HTTP/1.1\r\nAuthorization: Bearer real-secret\r\nHost: 192.168.1.10:8080\r\n\r\n"
        );
    }

    #[test]
    fn extract_http_host_case_insensitive_lowercased() {
        let buf = b"GET / HTTP/1.1\r\nhost: Example.COM\r\n\r\n";
        assert_eq!(extract_http_host(buf), Some("example.com".into()));
    }

    #[test]
    fn extract_http_host_no_host_header() {
        let buf = b"GET / HTTP/1.1\r\nX-Other: foo\r\n\r\n";
        assert_eq!(extract_http_host(buf), None);
    }

    #[test]
    fn extract_http_host_incomplete_headers() {
        let buf = b"GET / HTTP/1.1\r\nHost: x";
        assert_eq!(extract_http_host(buf), None);
    }

    #[test]
    fn extract_http_host_tls_first_byte() {
        let buf = [0x16u8, 0x03, 0x01, 0x00, 0x01];
        assert_eq!(extract_http_host(&buf), None);
    }

    #[test]
    fn http_403_answers_only_confirmed_http1() {
        let get = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert!(first_flight_is_http(get));
        assert!(!first_flight_is_http(b""));
        assert!(!first_flight_is_http(&[0x16, 0x03, 0x01]));
        assert!(!first_flight_is_http(b"\x00\x01binary"));
    }

    #[test]
    fn extract_http_host_with_many_headers() {
        // Far more headers than a small fixed parse array would hold: the Host
        // must still be found rather than the request looking hostless.
        let mut req = Vec::from(&b"GET / HTTP/1.1\r\n"[..]);
        for i in 0..100 {
            req.extend_from_slice(format!("X-Pad-{i}: v\r\n").as_bytes());
        }
        req.extend_from_slice(b"Host: example.com\r\n\r\n");
        assert_eq!(extract_http_host(&req), Some("example.com".into()));
    }

    // ── plain-HTTP secret substitution ────────────────────────────────────────

    use microsandbox_types::HttpDenyResponseFormat;
    use std::sync::Arc;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;

    use crate::secrets::config::{
        HostPattern, SecretEntry, SecretSubstitution, SecretViolationAction, SecretsConfig,
    };

    fn make_plain_http_secret(placeholder: &str, value: &str, require_tls: bool) -> SecretsConfig {
        SecretsConfig {
            secrets: vec![SecretEntry {
                env_var: "API_KEY".into(),
                value: zeroize::Zeroizing::new(value.into()),
                source: None,
                placeholder: placeholder.into(),
                allowed_hosts: vec![HostPattern::Any],
                substitution: SecretSubstitution {
                    headers: true,
                    header_fields: Vec::new(),
                    query: false,
                    body: false,
                },
                passthrough_hosts: Vec::new(),
                violation_action: None,
                require_tls_identity: require_tls,
            }],
            ..Default::default()
        }
    }

    fn make_host_bound_secret(placeholder: &str, value: &str, host: &str) -> SecretsConfig {
        SecretsConfig {
            secrets: vec![SecretEntry {
                env_var: "API_KEY".into(),
                value: zeroize::Zeroizing::new(value.into()),
                source: None,
                placeholder: placeholder.into(),
                allowed_hosts: vec![HostPattern::Exact(host.into())],
                substitution: SecretSubstitution::default(),
                passthrough_hosts: Vec::new(),
                violation_action: None,
                require_tls_identity: true,
            }],
            ..Default::default()
        }
    }

    #[test]
    fn sanitize_connect_headers_blocks_placeholder_metadata_header_by_default() {
        let secrets = make_host_bound_secret("$MSB_KEY", "real-secret-value", "example.com");
        let headers = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Bearer $MSB_KEY\r\nUser-Agent: curl\r\n\r\n";

        assert_eq!(
            sanitize_connect_headers(headers, &secrets),
            Err(SecretViolationAction::BlockAndLog)
        );
    }

    #[test]
    fn sanitize_connect_headers_respects_block_and_terminate() {
        let mut secrets = make_host_bound_secret("$MSB_KEY", "real-secret-value", "example.com");
        secrets.violation_action = SecretViolationAction::BlockAndTerminate;
        let headers = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Bearer $MSB_KEY\r\n\r\n";

        assert_eq!(
            sanitize_connect_headers(headers, &secrets),
            Err(SecretViolationAction::BlockAndTerminate)
        );
    }

    #[test]
    fn sanitize_connect_headers_respects_explicit_passthrough() {
        let mut secrets = make_host_bound_secret("$MSB_KEY", "real-secret-value", "example.com");
        secrets.secrets[0].passthrough_hosts = vec![HostPattern::Any];
        let headers = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Bearer $MSB_KEY\r\n\r\n";

        let sanitized = sanitize_connect_headers(headers, &secrets).unwrap();

        assert_eq!(sanitized.as_ref(), headers);
        assert!(
            !String::from_utf8_lossy(sanitized.as_ref()).contains("real-secret-value"),
            "passthrough must never substitute real secrets into CONNECT metadata"
        );
    }

    #[test]
    fn sanitize_connect_headers_keeps_safe_metadata_headers() {
        let secrets = make_host_bound_secret("$MSB_KEY", "real-secret-value", "example.com");
        let headers =
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nUser-Agent: curl\r\n\r\n";

        let sanitized = sanitize_connect_headers(headers, &secrets).unwrap();

        assert_eq!(sanitized.as_ref(), headers);
    }

    #[test]
    fn sanitize_connect_headers_blocks_placeholder_in_request_line() {
        let secrets = make_host_bound_secret("$MSB_KEY", "real-secret-value", "example.com");
        let headers = b"CONNECT $MSB_KEY:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";

        assert_eq!(
            sanitize_connect_headers(headers, &secrets),
            Err(SecretViolationAction::BlockAndLog)
        );
    }

    async fn spawn_sink() -> (SocketAddr, JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut received = Vec::new();
            let mut buf = vec![0u8; 4096];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => received.extend_from_slice(&buf[..n]),
                }
            }
            received
        });
        (addr, handle)
    }

    async fn assert_server_first_banner_is_immediate(
        policy: NetworkPolicy,
        tls_state: Option<Arc<TlsState>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"READY\n").await.unwrap();
            let mut received = Vec::new();
            stream.read_to_end(&mut received).await.unwrap();
        });

        let (from_tx, from_rx) = mpsc::channel::<Bytes>(8);
        let (to_tx, mut to_rx) = mpsc::channel::<Bytes>(8);
        spawn_tcp_proxy(
            &tokio::runtime::Handle::current(),
            addr,
            addr,
            from_rx,
            to_tx,
            Arc::new(SharedState::new(4)),
            Arc::new(policy),
            Arc::new(SecretsConfig::default()),
            tls_state,
            false,
            Arc::new(ProxyConnectState::new()),
            None,
        );

        let banner = tokio::time::timeout(Duration::from_secs(1), to_rx.recv())
            .await
            .expect("server-first banner was delayed by a pre-connect peek")
            .expect("proxy closed before relaying the server-first banner");
        assert_eq!(banner, b"READY\n"[..]);

        drop(from_tx);
        tokio::time::timeout(Duration::from_secs(7), server)
            .await
            .expect("proxy did not close the upstream connection")
            .unwrap();
    }

    #[tokio::test]
    async fn server_first_connection_skips_unrelated_domain_policy_peek() {
        let policy = NetworkPolicy {
            default_egress: Action::Allow,
            default_ingress: Action::Allow,
            rules: vec![allow_https("unused.example")],
        };

        assert_server_first_banner_is_immediate(policy, None).await;

        // These domain rules match the TCP protocol and port, so only the
        // later address/default allow can avoid waiting for client bytes.
        for rules in [
            vec![Rule::allow_egress(Destination::Domain(
                "unused.example".parse().unwrap(),
            ))],
            vec![
                Rule::allow_egress(Destination::Domain("unused.example".parse().unwrap())),
                Rule::allow_egress(Destination::Cidr("127.0.0.0/8".parse().unwrap())),
            ],
        ] {
            let default_egress = if rules.len() == 1 {
                Action::Allow
            } else {
                Action::Deny
            };
            assert_server_first_banner_is_immediate(
                NetworkPolicy {
                    default_egress,
                    default_ingress: Action::Allow,
                    rules,
                },
                None,
            )
            .await;
        }
    }

    #[tokio::test]
    async fn server_first_connection_skips_eager_connect_peek() {
        assert_server_first_banner_is_immediate(
            NetworkPolicy::default(),
            Some(intercepting_tls_state()),
        )
        .await;
    }

    fn intercepting_tls_state() -> Arc<TlsState> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        Arc::new(
            TlsState::new(
                microsandbox_types::TlsConfig::default(),
                crate::secrets::handle::SecretsHandle::new(SecretsConfig::default()),
            )
            .unwrap(),
        )
    }

    /// NATS shape: the server greets first, then the client's first line
    /// starts with `CONNECT {`. A host-scoped secret makes the proxy gather
    /// the first flight while it relays the greeting.
    #[tokio::test]
    async fn client_connect_line_after_server_greeting_is_relayed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"INFO {}\r\n").await.unwrap();
            let mut received = Vec::new();
            stream.read_to_end(&mut received).await.unwrap();
            received
        });

        let (from_tx, from_rx) = mpsc::channel::<Bytes>(8);
        let (to_tx, mut to_rx) = mpsc::channel::<Bytes>(8);
        spawn_tcp_proxy(
            &tokio::runtime::Handle::current(),
            addr,
            addr,
            from_rx,
            to_tx,
            Arc::new(SharedState::new(4)),
            Arc::new(NetworkPolicy::default()),
            Arc::new(make_host_bound_secret("$KEY", "v", "api.example.com")),
            Some(intercepting_tls_state()),
            false,
            Arc::new(ProxyConnectState::new()),
            None,
        );

        let greeting = tokio::time::timeout(Duration::from_secs(1), to_rx.recv())
            .await
            .expect("server greeting was not relayed")
            .expect("proxy closed before relaying the server greeting");
        assert_eq!(greeting, b"INFO {}\r\n"[..]);

        let client_line = b"CONNECT {\"verbose\":false}\r\nPING\r\n";
        from_tx.send(Bytes::from_static(client_line)).await.unwrap();
        drop(from_tx);

        let received = tokio::time::timeout(Duration::from_secs(7), server)
            .await
            .expect("proxy did not close the upstream connection")
            .unwrap();
        assert_eq!(received, client_line);
    }

    #[tokio::test]
    async fn chunk_after_forwarded_first_flight_is_relayed() {
        let (addr, sink) = spawn_sink().await;
        let (from_tx, from_rx) = mpsc::channel::<Bytes>(8);
        let (to_tx, _to_rx) = mpsc::channel::<Bytes>(8);
        let headers: &[u8] =
            b"POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1\r\n\r\n";
        from_tx.send(Bytes::from_static(headers)).await.unwrap();
        from_tx.send(Bytes::from_static(b"C")).await.unwrap();
        drop(from_tx);

        let result = TcpProxy::new(
            None,
            addr,
            UpstreamTcpTarget::direct(addr),
            from_rx,
            to_tx,
            Arc::new(SharedState::new(4)),
            Arc::new(NetworkPolicy::default()),
            SecretsHandle::new(make_host_bound_secret("$KEY", "v", "api.example.com")),
            Some(intercepting_tls_state()),
            false,
            Arc::new(ProxyConnectState::new()),
            None,
            tokio::sync::watch::channel(None).1,
        )
        .try_run()
        .await;

        assert_eq!(sink.await.unwrap(), [headers, b"C"].concat());
        result.unwrap();
    }

    async fn relay_through_proxy(
        request: Vec<u8>,
        secrets: SecretsConfig,
        handle: JoinHandle<Vec<u8>>,
        server_addr: SocketAddr,
    ) -> Vec<u8> {
        relay_through_proxy_with_policy(
            request,
            Arc::new(SharedState::new(4)),
            Arc::new(NetworkPolicy::default()),
            secrets,
            handle,
            server_addr,
        )
        .await
    }

    async fn relay_through_proxy_with_policy(
        request: Vec<u8>,
        shared: Arc<SharedState>,
        policy: Arc<NetworkPolicy>,
        secrets: SecretsConfig,
        handle: JoinHandle<Vec<u8>>,
        server_addr: SocketAddr,
    ) -> Vec<u8> {
        relay_chunks_through_proxy_with_policy(
            vec![request],
            shared,
            policy,
            secrets,
            handle,
            server_addr,
        )
        .await
    }

    async fn relay_chunks_through_proxy_with_policy(
        chunks: Vec<Vec<u8>>,
        shared: Arc<SharedState>,
        policy: Arc<NetworkPolicy>,
        secrets: SecretsConfig,
        handle: JoinHandle<Vec<u8>>,
        server_addr: SocketAddr,
    ) -> Vec<u8> {
        let (from_tx, from_rx) = mpsc::channel::<Bytes>(8);
        let (to_tx, _to_rx) = mpsc::channel::<Bytes>(8);
        let secrets = SecretsHandle::new(secrets);
        let proxy_connect = Arc::new(ProxyConnectState::new());

        for chunk in chunks {
            from_tx.send(Bytes::from(chunk)).await.unwrap();
        }
        drop(from_tx);

        TcpProxy::new(
            None,
            server_addr,
            UpstreamTcpTarget::direct(server_addr),
            from_rx,
            to_tx,
            shared,
            policy,
            secrets,
            None,
            false,
            proxy_connect,
            None,
            tokio::sync::watch::channel(None).1,
        )
        .try_run()
        .await
        .unwrap();

        handle.await.unwrap()
    }

    #[tokio::test]
    async fn plain_http_unrelated_domain_preserves_any_host_secret_switches() {
        for allow_by_address in [false, true] {
            let (addr, sink) = spawn_sink().await;
            let mut rules = vec![allow_https("unused.example")];
            if allow_by_address {
                rules.insert(
                    0,
                    Rule::allow_egress(Destination::Cidr("127.0.0.0/8".parse().unwrap())),
                );
            }
            let policy = Arc::new(NetworkPolicy {
                default_egress: if allow_by_address {
                    Action::Deny
                } else {
                    Action::Allow
                },
                default_ingress: Action::Allow,
                rules,
            });
            let secrets = make_plain_http_secret("$MSB_KEY", "real-secret", false);
            // Exercise proxy handler selection, not just the handler directly:
            // both requests are permitted, and this secret has no host pin.
            let chunks = vec![
                b"GET /one HTTP/1.1\r\nHost: a.example\r\nAuthorization: $MSB_KEY\r\n\r\n".to_vec(),
                b"GET /two HTTP/1.1\r\nHost: b.example\r\nAuthorization: $MSB_KEY\r\n\r\n".to_vec(),
            ];
            let expected = String::from_utf8(chunks.concat())
                .unwrap()
                .replace("$MSB_KEY", "real-secret");

            let wire = tokio::time::timeout(
                Duration::from_secs(10),
                relay_chunks_through_proxy_with_policy(
                    chunks,
                    Arc::new(SharedState::new(4)),
                    policy,
                    secrets,
                    sink,
                    addr,
                ),
            )
            .await
            .expect("proxy did not finish the host-switch requests");

            assert_eq!(
                String::from_utf8(wire).unwrap(),
                expected,
                "address rule: {allow_by_address}"
            );
        }
    }

    #[tokio::test]
    async fn plain_http_unrelated_domain_keeps_scoped_secret_host_pin() {
        for allow_by_address in [false, true] {
            let (addr, sink) = spawn_sink().await;
            let mut rules = vec![allow_https("unused.example")];
            if allow_by_address {
                rules.insert(
                    0,
                    Rule::allow_egress(Destination::Cidr("127.0.0.0/8".parse().unwrap())),
                );
            }
            let policy = Arc::new(NetworkPolicy {
                default_egress: if allow_by_address {
                    Action::Deny
                } else {
                    Action::Allow
                },
                default_ingress: Action::Allow,
                rules,
            });
            let shared = Arc::new(shared_with("a.example", "127.0.0.1"));
            let mut secrets = make_host_bound_secret("$MSB_KEY", "real-secret", "a.example");
            secrets.secrets[0].require_tls_identity = false;
            // A broad network allowance must not let a secret selected for the
            // first host reach a different host on the same keep-alive connection.
            let chunks = vec![
                b"GET /one HTTP/1.1\r\nHost: a.example\r\nAuthorization: $MSB_KEY\r\n\r\n".to_vec(),
                b"GET /two HTTP/1.1\r\nHost: b.example\r\nAuthorization: $MSB_KEY\r\n\r\n".to_vec(),
            ];

            let wire = tokio::time::timeout(
                Duration::from_secs(10),
                relay_chunks_through_proxy_with_policy(chunks, shared, policy, secrets, sink, addr),
            )
            .await
            .expect("proxy did not reject the scoped-secret host switch");

            assert_eq!(
                wire, b"GET /one HTTP/1.1\r\nHost: a.example\r\nAuthorization: real-secret\r\n\r\n",
                "address rule: {allow_by_address}",
            );
        }
    }

    #[tokio::test]
    async fn line_protocol_on_address_rule_skips_unrelated_domain_authority() {
        let (addr, sink) = spawn_sink().await;
        let policy = Arc::new(NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![
                Rule {
                    direction: crate::policy::Direction::Egress,
                    destination: Destination::Cidr("127.0.0.1/32".parse().unwrap()),
                    protocols: vec![Protocol::Tcp],
                    ports: vec![PortRange::single(addr.port())],
                    action: Action::Allow,
                },
                allow_https("unused.example"),
            ],
        });
        let chunks: Vec<Vec<u8>> = vec![
            b"CONNECT {\"verbose\":false}\r\nPING\r\n".to_vec(),
            b"SUB > 1\r\n".to_vec(),
            b"PUB foo 2\r\nhi\r\n".to_vec(),
            b"HPUB a.b _INBOX.x.2 22 24\r\nNATS/1.0\r\nA: b\r\n\r\nhi\r\n".to_vec(),
        ];
        let want = chunks.concat();

        let wire = relay_chunks_through_proxy_with_policy(
            chunks,
            Arc::new(SharedState::new(4)),
            policy,
            SecretsConfig::default(),
            sink,
            addr,
        )
        .await;

        assert_eq!(wire, want);
    }

    #[tokio::test]
    async fn plain_http_domain_policy_allows_matching_host() {
        let (addr, sink) = spawn_sink().await;
        let shared = Arc::new(shared_with("allowed.example", "127.0.0.1"));
        let policy = Arc::new(NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![allow_tcp("allowed.example", addr.port())],
        });

        let wire = relay_through_proxy_with_policy(
            b"GET / HTTP/1.1\r\nHost: allowed.example\r\n\r\n".to_vec(),
            shared,
            policy,
            SecretsConfig::default(),
            sink,
            addr,
        )
        .await;

        assert_eq!(wire, b"GET / HTTP/1.1\r\nHost: allowed.example\r\n\r\n");
    }

    #[tokio::test]
    async fn plain_http_domain_policy_blocks_host_switch() {
        let (addr, sink) = spawn_sink().await;
        let shared = Arc::new(shared_with("allowed.example", "127.0.0.1"));
        let policy = Arc::new(NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![allow_tcp("allowed.example", addr.port())],
        });

        let wire = relay_through_proxy_with_policy(
            b"GET / HTTP/1.1\r\nHost: denied.example\r\n\r\n".to_vec(),
            shared,
            policy,
            SecretsConfig::default(),
            sink,
            addr,
        )
        .await;

        assert!(
            wire.is_empty(),
            "switched HTTP authority must not reach upstream, got: {wire:?}"
        );
    }

    #[tokio::test]
    async fn plain_http_domain_policy_blocks_keep_alive_host_switch() {
        let (addr, sink) = spawn_sink().await;
        let shared = Arc::new(shared_with("allowed.example", "127.0.0.1"));
        let policy = Arc::new(NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![allow_tcp("allowed.example", addr.port())],
        });

        let wire = relay_chunks_through_proxy_with_policy(
            vec![
                b"GET /one HTTP/1.1\r\nHost: allowed.example\r\n\r\n".to_vec(),
                b"GET /two HTTP/1.1\r\nHost: denied.example\r\n\r\n".to_vec(),
            ],
            shared,
            policy,
            SecretsConfig::default(),
            sink,
            addr,
        )
        .await;

        assert_eq!(wire, b"GET /one HTTP/1.1\r\nHost: allowed.example\r\n\r\n");
    }

    /// Relay `chunks` as separate guest reads through a proxy with one domain
    /// rule and no secrets. The guest side stays open, so the proxy must close
    /// the connection by itself. Returns the bytes upstream received and
    /// whether sandbox termination was requested.
    ///
    /// Both the proxy and the upstream sink are bounded. A regression that
    /// refuses the guest *before* dialing leaks the proxy future but never
    /// connects the sink, so the sink wait has its own deadline and aborts the
    /// task instead of hanging `cargo test` forever.
    async fn relay_h2c_until_proxy_closes(chunks: Vec<Vec<u8>>) -> (Vec<u8>, bool) {
        let (addr, mut sink) = spawn_sink().await;
        let shared = Arc::new(shared_with("allowed.example", "127.0.0.1"));
        let terminated = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = terminated.clone();
        shared.set_termination_hook(Arc::new(move || {
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
        }));
        let policy = Arc::new(NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![allow_tcp("allowed.example", addr.port())],
        });
        let (from_tx, from_rx) = mpsc::channel::<Bytes>(chunks.len());
        let (to_tx, _to_rx) = mpsc::channel::<Bytes>(8);
        for chunk in chunks {
            from_tx.send(Bytes::from(chunk)).await.unwrap();
        }

        let proxy = TcpProxy::new(
            None,
            addr,
            UpstreamTcpTarget::direct(addr),
            from_rx,
            to_tx,
            shared,
            policy,
            SecretsHandle::new(SecretsConfig::default()),
            None,
            false,
            Arc::new(ProxyConnectState::new()),
            None,
            tokio::sync::watch::channel(None).1,
        )
        .try_run();
        tokio::time::timeout(Duration::from_secs(5), proxy)
            .await
            .expect("proxy kept the guest connection open")
            .unwrap();
        drop(from_tx);

        let wire = match tokio::time::timeout(Duration::from_secs(5), &mut sink).await {
            Ok(wire) => wire.unwrap(),
            Err(_) => {
                sink.abort();
                panic!(
                    "upstream sink never accepted a connection; the proxy refused the guest before dialing"
                );
            }
        };
        (wire, terminated.load(std::sync::atomic::Ordering::SeqCst))
    }

    /// A valid h2c first request: preface, empty SETTINGS, then `:method GET`,
    /// `:scheme http`, `:path /` and an incrementally indexed `:authority`
    /// (index 62).
    fn h2c_first_request(authority: &[u8]) -> Vec<u8> {
        let mut block = vec![0x82, 0x86, 0x84, 0x41, authority.len() as u8];
        block.extend_from_slice(authority);
        let mut first = H2_PREFACE.to_vec();
        first.extend(h2_frame(H2_SETTINGS, 0, 0, &[]));
        first.extend(h2_frame(
            H2_HEADERS,
            H2_END_STREAM | H2_END_HEADERS,
            1,
            &block,
        ));
        first
    }

    /// The wire bytes for [`h2c_first_request`]: the proxy re-encodes every
    /// field as a never-indexed raw literal.
    fn h2c_first_request_wire(authority: &[u8]) -> Vec<u8> {
        let mut expected_block = Vec::new();
        for (name, value) in [
            (&b":method"[..], &b"GET"[..]),
            (b":scheme", b"http"),
            (b":path", b"/"),
            (b":authority", authority),
        ] {
            expected_block.extend_from_slice(&[0x10, name.len() as u8]);
            expected_block.extend_from_slice(name);
            expected_block.push(value.len() as u8);
            expected_block.extend_from_slice(value);
        }
        let mut expected = H2_PREFACE.to_vec();
        expected.extend(h2_frame(H2_SETTINGS, 0, 0, &[]));
        expected.extend(h2_frame(
            H2_HEADERS,
            H2_END_STREAM | H2_END_HEADERS,
            1,
            &expected_block,
        ));
        expected
    }

    /// One HTTP/2 frame.
    fn h2_frame(kind: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
        let mut frame = (payload.len() as u32).to_be_bytes()[1..].to_vec();
        frame.extend_from_slice(&[kind, flags]);
        frame.extend_from_slice(&stream_id.to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    const H2_HEADERS: u8 = 0x1;
    const H2_SETTINGS: u8 = 0x4;
    const H2_CONTINUATION: u8 = 0x9;
    const H2_END_STREAM: u8 = 0x1;
    const H2_END_HEADERS: u8 = 0x4;

    async fn relay_h2c_with_unrelated_domain_and_scoped_secret(
        chunks: Vec<Vec<u8>>,
        allow_by_address: bool,
    ) -> Vec<u8> {
        let (addr, sink) = spawn_sink().await;
        let mut rules = vec![allow_https("unused.example")];
        if allow_by_address {
            rules.insert(
                0,
                Rule::allow_egress(Destination::Cidr("127.0.0.0/8".parse().unwrap())),
            );
        }
        let policy = Arc::new(NetworkPolicy {
            default_egress: if allow_by_address {
                Action::Deny
            } else {
                Action::Allow
            },
            default_ingress: Action::Allow,
            rules,
        });
        // Permit plaintext substitution in principle, but do not provide a
        // trusted identity: an HTTP/2 authority alone cannot authorize a secret.
        let mut secrets = make_host_bound_secret("$MSB_KEY", "real-secret", "allowed.example");
        secrets.secrets[0].require_tls_identity = false;
        tokio::time::timeout(
            Duration::from_secs(10),
            relay_chunks_through_proxy_with_policy(
                chunks,
                Arc::new(SharedState::new(4)),
                policy,
                secrets,
                sink,
                addr,
            ),
        )
        .await
        .expect("proxy did not finish the HTTP/2 requests")
    }

    #[tokio::test]
    async fn h2c_unrelated_domain_allows_requests_without_secret_placeholders() {
        for allow_by_address in [false, true] {
            let wire = relay_h2c_with_unrelated_domain_and_scoped_secret(
                vec![h2c_first_request(b"allowed.example")],
                allow_by_address,
            )
            .await;

            assert_eq!(
                wire,
                h2c_first_request_wire(b"allowed.example"),
                "address rule: {allow_by_address}",
            );
        }
    }

    #[tokio::test]
    async fn h2c_unrelated_domain_still_blocks_malformed_hpack() {
        for allow_by_address in [false, true] {
            let malformed = h2_frame(
                H2_HEADERS,
                H2_END_STREAM | H2_END_HEADERS,
                3,
                &[0x82, 0x86, 0x84, 0xbe, 0xff],
            );
            let wire = relay_h2c_with_unrelated_domain_and_scoped_secret(
                vec![h2c_first_request(b"allowed.example"), malformed],
                allow_by_address,
            )
            .await;

            // The valid first stream passes; the truncated HPACK integer in
            // the next stream must close the connection before it is forwarded.
            assert_eq!(
                wire,
                h2c_first_request_wire(b"allowed.example"),
                "address rule: {allow_by_address}",
            );
        }
    }

    #[tokio::test]
    async fn h2c_unrelated_domain_still_blocks_unverified_scoped_secret() {
        for allow_by_address in [false, true] {
            // Reuse the first request's authority, then encode an unindexed
            // Authorization header containing the scoped placeholder.
            let mut block = vec![0x82, 0x86, 0x84, 0xbe, 0x00, 13];
            block.extend_from_slice(b"authorization");
            block.push(8);
            block.extend_from_slice(b"$MSB_KEY");
            let secret_request = h2_frame(H2_HEADERS, H2_END_STREAM | H2_END_HEADERS, 3, &block);
            let wire = relay_h2c_with_unrelated_domain_and_scoped_secret(
                vec![h2c_first_request(b"allowed.example"), secret_request],
                allow_by_address,
            )
            .await;

            assert_eq!(
                wire,
                h2c_first_request_wire(b"allowed.example"),
                "address rule: {allow_by_address}",
            );
        }
    }

    #[tokio::test]
    async fn h2c_malformed_hpack_block_is_blocked_under_domain_policy() {
        // Prior-knowledge HTTP/2 whose only HEADERS block is `ff`: a truncated
        // indexed-field integer. A domain rule alone installs the secrets
        // handler here, with no secrets configured.
        let mut request = H2_PREFACE.to_vec();
        request.extend(h2_frame(
            H2_HEADERS,
            H2_END_STREAM | H2_END_HEADERS,
            1,
            &[0xff],
        ));

        let (wire, terminated) = relay_h2c_until_proxy_closes(vec![request]).await;

        // The whole first flight is rejected, so not even the preface is sent.
        assert!(
            wire.is_empty(),
            "malformed block reached upstream: {wire:02x?}"
        );
        assert!(!terminated);
    }

    #[tokio::test]
    async fn h2c_late_hpack_error_closes_connection_after_valid_blocks() {
        // `82 86 84` = GET, http, `/`. `41 0f ...` adds `:authority` to the
        // guest's dynamic table, and `be` refers to it. The second block ends
        // with a truncated integer (`ff`), so the structural check rejects it
        // before the decoder runs; the third block is never reached.
        let authority = b"allowed.example";
        let first = h2c_first_request(authority);
        let flags = H2_END_STREAM | H2_END_HEADERS;
        let second = h2_frame(H2_HEADERS, flags, 3, &[0x82, 0x86, 0x84, 0xbe, 0xff]);
        let third = h2_frame(H2_HEADERS, flags, 5, &[0x82, 0x86, 0x84, 0xbe]);

        let (wire, terminated) = relay_h2c_until_proxy_closes(vec![first, second, third]).await;

        // The first request is re-encoded as never-indexed raw literals;
        // nothing from stream 3 or 5 is forwarded.
        assert_eq!(wire, h2c_first_request_wire(authority));
        assert!(!terminated);
    }

    #[tokio::test]
    async fn h2c_decoder_error_after_partial_insertion_closes_connection() {
        // The failing block is structurally complete, so the structural check
        // accepts it and the decoder runs. `82 86 84` = GET, http, `/`; `be` is
        // the authority inserted at index 62 by the first block. `40 03 78 2d
        // 61 01 31` is an incremental literal that inserts `x-a: 1` at index 62
        // (moving the authority to 63), and the final `80` is an indexed field
        // with the invalid index 0. `httlib-hpack` has already applied the
        // insertion when it reports the error. The third request would now
        // reference the authority through index `bf` (63), but the connection
        // must be closed first, so nothing leaks upstream and the sandbox is
        // not terminated.
        let authority = b"allowed.example";
        let first = h2c_first_request(authority);
        let flags = H2_END_STREAM | H2_END_HEADERS;
        let failing = h2_frame(
            H2_HEADERS,
            flags,
            3,
            &[
                0x82, 0x86, 0x84, 0xbe, 0x40, 0x03, 0x78, 0x2d, 0x61, 0x01, 0x31, 0x80,
            ],
        );
        let third = h2_frame(H2_HEADERS, flags, 5, &[0x82, 0x86, 0x84, 0xbf]);

        let (wire, terminated) = relay_h2c_until_proxy_closes(vec![first, failing, third]).await;

        assert_eq!(wire, h2c_first_request_wire(authority));
        assert!(!terminated);
    }

    #[tokio::test]
    async fn h2c_fragmented_malformed_hpack_block_is_blocked() {
        // The block `7f c5` (truncated integer) is split across HEADERS and
        // CONTINUATION, and every frame is split across guest reads.
        let settings = h2_frame(H2_SETTINGS, 0, 0, &[]);
        let headers = h2_frame(H2_HEADERS, H2_END_STREAM, 1, &[0x7f]);
        let continuation = h2_frame(H2_CONTINUATION, H2_END_HEADERS, 1, &[0xc5]);
        let (preface_head, preface_tail) = H2_PREFACE.split_at(18);
        let chunks = vec![
            preface_head.to_vec(),
            [preface_tail, &settings[..4]].concat(),
            [&settings[4..], &headers[..9]].concat(),
            headers[9..].to_vec(),
            continuation[..5].to_vec(),
            continuation[5..].to_vec(),
        ];

        let (wire, terminated) = relay_h2c_until_proxy_closes(chunks).await;

        assert_eq!(wire, [H2_PREFACE, &settings[..]].concat());
        assert!(!terminated);
    }

    #[test]
    fn strict_hostname_allow_blocks_sni_authority_before_tcp_dial() {
        assert!(first_flight_is_opaque(
            Some("allowed.example"),
            &synthetic_client_hello("allowed.example"),
        ));
    }

    #[test]
    fn strict_hostname_allow_blocks_tls_without_sni_before_tcp_dial() {
        assert!(first_flight_is_opaque(None, &[0x16, 0x03, 0x01]));
    }

    #[test]
    fn strict_hostname_allow_leaves_plain_http_for_authority_validation() {
        assert!(!first_flight_is_opaque(None, b"GET / HTTP/1.1\r\n"));
    }

    #[tokio::test]
    async fn strict_mode_blocks_hostname_allowed_opaque_tls() {
        let dst = SocketAddr::new("127.0.0.1".parse().unwrap(), 443);
        let shared = Arc::new(shared_with("allowed.example", "127.0.0.1"));
        let policy = Arc::new(NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![allow_tcp("allowed.example", dst.port())],
        });
        let proxy_connect = Arc::new(ProxyConnectState::new());
        let (from_tx, from_rx) = mpsc::channel::<Bytes>(8);
        let (to_tx, _to_rx) = mpsc::channel::<Bytes>(8);

        from_tx
            .send(Bytes::from(synthetic_client_hello("allowed.example")))
            .await
            .unwrap();
        drop(from_tx);

        TcpProxy::new(
            None,
            dst,
            UpstreamTcpTarget::direct(dst),
            from_rx,
            to_tx,
            shared,
            policy,
            SecretsHandle::new(SecretsConfig::default()),
            None,
            true,
            proxy_connect.clone(),
            None,
            tokio::sync::watch::channel(None).1,
        )
        .try_run()
        .await
        .unwrap();

        assert_eq!(proxy_connect.status(), ProxyConnectStatus::PolicyDenied);
    }

    #[tokio::test]
    async fn hostname_denial_closes_before_dial_for_invalid_sni() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dst = listener.local_addr().unwrap();
        let policy = Arc::new(NetworkPolicy {
            default_egress: Action::Allow,
            rules: vec![Rule::deny_egress(Destination::Domain(
                "blocked.example".parse().unwrap(),
            ))],
            ..NetworkPolicy::allow_all()
        });

        for name in ["blocked.example.", "blocked.example.."] {
            let shared = Arc::new(shared_with("allowed.example", "127.0.0.1"));
            let status = Arc::new(ProxyConnectState::new());
            let (from_tx, from_rx) = mpsc::channel(1);
            let (to_tx, _to_rx) = mpsc::channel(1);
            from_tx
                .send(Bytes::from(synthetic_client_hello(name)))
                .await
                .unwrap();
            drop(from_tx);

            let result = TcpProxy::new(
                None,
                dst,
                UpstreamTcpTarget::direct(dst),
                from_rx,
                to_tx,
                shared,
                policy.clone(),
                SecretsHandle::new(SecretsConfig::default()),
                None,
                false,
                status.clone(),
                None,
                tokio::sync::watch::channel(None).1,
            )
            .try_run()
            .await;

            assert_eq!(result.is_err(), name.ends_with(".."), "{name}");
            assert_eq!(status.status(), ProxyConnectStatus::PolicyDenied, "{name}");
            assert!(
                tokio::time::timeout(Duration::from_millis(20), listener.accept())
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn strict_mode_leaves_default_allowed_opaque_tls_to_policy() {
        let dst = SocketAddr::new("127.0.0.1".parse().unwrap(), 9);
        let shared = Arc::new(SharedState::new(4));
        let policy = Arc::new(NetworkPolicy {
            default_egress: Action::Allow,
            default_ingress: Action::Allow,
            rules: vec![Rule::deny_egress(Destination::Domain(
                "blocked.example".parse().unwrap(),
            ))],
        });
        let proxy_connect = Arc::new(ProxyConnectState::new());
        let (from_tx, from_rx) = mpsc::channel::<Bytes>(8);
        let (to_tx, _to_rx) = mpsc::channel::<Bytes>(8);

        from_tx
            .send(Bytes::from(synthetic_client_hello("allowed.example")))
            .await
            .unwrap();
        drop(from_tx);

        let result = TcpProxy::new(
            None,
            dst,
            UpstreamTcpTarget::direct(dst),
            from_rx,
            to_tx,
            shared,
            policy,
            SecretsHandle::new(SecretsConfig::default()),
            None,
            true,
            proxy_connect.clone(),
            None,
            tokio::sync::watch::channel(None).1,
        )
        .try_run()
        .await;

        assert!(result.is_err(), "dummy upstream should refuse the dial");
        assert_eq!(
            proxy_connect.status(),
            ProxyConnectStatus::UpstreamConnectFailed
        );
    }

    #[tokio::test]
    async fn strict_plain_tcp_relays_websocket_ping_after_upgrade() {
        check_websocket_ping(None).await;
    }

    #[tokio::test]
    async fn strict_websocket_ping_after_gzip_chunked_response_on_same_connection() {
        const GET: &[u8] =
            b"GET /first HTTP/1.1\r\nHost: allowed.example\r\nConnection: TE\r\nTE: gzip\r\n\r\n";
        // One chunk containing the gzip member for "ok", followed by the last chunk.
        const OK: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n16\r\n\
            \x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff\xcb\xcf\x06\x00\x47\xdd\xdc\x79\x02\x00\x00\x00\r\n0\r\n\r\n";
        check_websocket_ping(Some((GET, OK))).await;
    }

    async fn check_websocket_ping(previous: Option<(&'static [u8], &'static [u8])>) {
        const REQUEST: &[u8] = b"GET /chat HTTP/1.1\r\nHost: allowed.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
        const RESPONSE: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
        const PING: &[u8] = &[0x89, 0x80, 1, 2, 3, 4];
        let check = async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (from_tx, from_rx) = mpsc::channel(4);
            let (to_tx, mut to_rx) = mpsc::channel(4);
            let policy = NetworkPolicy::none()
                .allow_domain("allowed.example")
                .unwrap();
            spawn_tcp_proxy(
                &tokio::runtime::Handle::current(),
                addr,
                addr,
                from_rx,
                to_tx,
                Arc::new(shared_with("allowed.example", "127.0.0.1")),
                Arc::new(policy),
                Arc::new(SecretsConfig::default()),
                None,
                true,
                Arc::new(ProxyConnectState::new()),
                None,
            );
            let exchanges = previous.into_iter().chain([(REQUEST, RESPONSE)]);
            let client_exchanges = exchanges.clone();
            let client = async {
                for (request, response) in client_exchanges {
                    from_tx.send(Bytes::from_static(request)).await.unwrap();
                    let mut received = Vec::new();
                    while received.len() < response.len() {
                        received.extend_from_slice(
                            &to_rx.recv().await.expect("closed during HTTP exchange"),
                        );
                    }
                    assert_eq!(received, response);
                }
                from_tx.send(Bytes::from_static(PING)).await.unwrap();
            };
            let server = async {
                let (mut upstream, _) = listener.accept().await.unwrap();
                for (request, response) in exchanges {
                    let mut forwarded = vec![0; request.len()];
                    upstream.read_exact(&mut forwarded).await.unwrap();
                    assert_eq!(forwarded, request);
                    upstream.write_all(response).await.unwrap();
                }
                let mut ping = [0; PING.len()];
                upstream
                    .read_exact(&mut ping)
                    .await
                    .expect("upstream should receive the ping after the upgrade");
                assert_eq!(ping, PING);
            };
            tokio::join!(client, server);
        };
        tokio::time::timeout(Duration::from_secs(5), check)
            .await
            .expect("WebSocket relay timed out");
    }

    #[tokio::test]
    async fn strict_mode_blocks_plain_tcp_non_http_under_hostname_allow() {
        for chunks in [
            vec![b"SSH-2.0-OpenSSH_9.0\r\n".to_vec()],
            vec![b"SSH-2.0".to_vec(), b"-OpenSSH_9.0\r\n".to_vec()],
            vec![
                b"GET /one HTTP/1.1\r\nHost: allowed.example\r\n\r\n".to_vec(),
                b"SSH-2.0-OpenSSH_9.0\r\n".to_vec(),
            ],
        ] {
            let (addr, sink) = spawn_sink().await;
            let shared = Arc::new(shared_with("allowed.example", "127.0.0.1"));
            let policy = Arc::new(NetworkPolicy {
                default_egress: Action::Deny,
                default_ingress: Action::Allow,
                rules: vec![allow_tcp("allowed.example", addr.port())],
            });
            let proxy_connect = Arc::new(ProxyConnectState::new());
            let (from_tx, from_rx) = mpsc::channel::<Bytes>(8);
            let (to_tx, _to_rx) = mpsc::channel::<Bytes>(8);
            let expect_http_first = chunks.len() == 2 && chunks[0].starts_with(b"GET ");

            for chunk in &chunks {
                from_tx.send(Bytes::from(chunk.clone())).await.unwrap();
            }
            drop(from_tx);

            TcpProxy::new(
                None,
                addr,
                UpstreamTcpTarget::direct(addr),
                from_rx,
                to_tx,
                shared,
                policy,
                SecretsHandle::new(SecretsConfig::default()),
                None,
                true,
                proxy_connect,
                None,
                tokio::sync::watch::channel(None).1,
            )
            .try_run()
            .await
            .unwrap();

            if expect_http_first {
                assert_eq!(sink.await.unwrap(), chunks[0]);
            } else {
                // Single-chunk non-HTTP may deny before dialing; drop sink if still waiting.
                let wire = match tokio::time::timeout(Duration::from_millis(200), sink).await {
                    Ok(wire) => wire.unwrap(),
                    Err(_) => Vec::new(),
                };
                assert!(
                    wire.is_empty(),
                    "non-HTTP payload reached upstream under strict hostname allow: {wire:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn non_strict_allows_plain_tcp_non_http_under_hostname_allow() {
        let (addr, sink) = spawn_sink().await;
        let shared = Arc::new(shared_with("allowed.example", "127.0.0.1"));
        let policy = Arc::new(NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![allow_tcp("allowed.example", addr.port())],
        });
        let (from_tx, from_rx) = mpsc::channel::<Bytes>(8);
        let (to_tx, _to_rx) = mpsc::channel::<Bytes>(8);
        let payload = b"SSH-2.0-OpenSSH_9.0\r\n";
        from_tx.send(Bytes::from_static(payload)).await.unwrap();
        drop(from_tx);

        TcpProxy::new(
            None,
            addr,
            UpstreamTcpTarget::direct(addr),
            from_rx,
            to_tx,
            shared,
            policy,
            SecretsHandle::new(SecretsConfig::default()),
            None,
            false,
            Arc::new(ProxyConnectState::new()),
            None,
            tokio::sync::watch::channel(None).1,
        )
        .try_run()
        .await
        .unwrap();

        assert_eq!(sink.await.unwrap(), payload);
    }

    #[tokio::test]
    async fn strict_hostname_plain_tcp_allows_h2c_and_blocks_fake_h2c_preface() {
        let (addr, sink) = spawn_sink().await;
        let shared = Arc::new(shared_with("allowed.example", "127.0.0.1"));
        let policy = Arc::new(NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![allow_tcp("allowed.example", addr.port())],
        });
        let (from_tx, from_rx) = mpsc::channel::<Bytes>(8);
        let (to_tx, _to_rx) = mpsc::channel::<Bytes>(8);
        let req = h2c_first_request(b"allowed.example");
        from_tx.send(Bytes::from(req)).await.unwrap();
        drop(from_tx);

        TcpProxy::new(
            None,
            addr,
            UpstreamTcpTarget::direct(addr),
            from_rx,
            to_tx,
            shared,
            policy.clone(),
            SecretsHandle::new(SecretsConfig::default()),
            None,
            true,
            Arc::new(ProxyConnectState::new()),
            None,
            tokio::sync::watch::channel(None).1,
        )
        .try_run()
        .await
        .unwrap();

        assert_eq!(
            sink.await.unwrap(),
            h2c_first_request_wire(b"allowed.example")
        );

        let (addr2, sink2) = spawn_sink().await;
        let shared2 = Arc::new(shared_with("allowed.example", "127.0.0.1"));
        let policy2 = Arc::new(NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![allow_tcp("allowed.example", addr2.port())],
        });
        let (from_tx2, from_rx2) = mpsc::channel::<Bytes>(8);
        let (to_tx2, _to_rx2) = mpsc::channel::<Bytes>(8);
        from_tx2
            .send(Bytes::from_static(b"PRI * HTTP/2.0\r\n"))
            .await
            .unwrap();
        from_tx2
            .send(Bytes::from_static(b"SSH-2.0-OpenSSH_9.0\r\n"))
            .await
            .unwrap();
        drop(from_tx2);

        let _ = TcpProxy::new(
            None,
            addr2,
            UpstreamTcpTarget::direct(addr2),
            from_rx2,
            to_tx2,
            shared2,
            policy2,
            SecretsHandle::new(SecretsConfig::default()),
            None,
            true,
            Arc::new(ProxyConnectState::new()),
            None,
            tokio::sync::watch::channel(None).1,
        )
        .try_run()
        .await;

        assert!(sink2.await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn strict_hostname_plain_tcp_blocks_non_http_after_dns_ttl_expires() {
        let (addr, sink) = spawn_sink().await;
        let shared = Arc::new(SharedState::new(4));
        shared.cache_resolved_hostname(
            "allowed.example",
            crate::netstack::shared::ResolvedHostnameFamily::Ipv4,
            [addr.ip()],
            Duration::from_millis(20),
        );
        let policy = Arc::new(NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![allow_tcp("allowed.example", addr.port())],
        });
        let (from_tx, from_rx) = mpsc::channel::<Bytes>(8);
        let (to_tx, _to_rx) = mpsc::channel::<Bytes>(8);

        from_tx.send(Bytes::from_static(b"GET ")).await.unwrap();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = from_tx
                .send(Bytes::from_static(b"SSH-2.0-OpenSSH_9.0\r\n"))
                .await;
        });

        let result = TcpProxy::new(
            None,
            addr,
            UpstreamTcpTarget::direct(addr),
            from_rx,
            to_tx,
            shared,
            policy,
            SecretsHandle::new(SecretsConfig::default()),
            None,
            true,
            Arc::new(ProxyConnectState::new()),
            None,
            tokio::sync::watch::channel(None).1,
        )
        .try_run()
        .await;

        result.unwrap();
        assert!(sink.await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn server_first_http_like_binary_first_flight_is_forwarded() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream
                .write_all(b"binary server-first greeting")
                .await
                .unwrap();
            stream.flush().await.unwrap();

            let mut received = Vec::new();
            stream.read_to_end(&mut received).await.unwrap();
            received
        });

        let (from_tx, from_rx) = mpsc::channel::<Bytes>(8);
        let (to_tx, mut to_rx) = mpsc::channel::<Bytes>(8);
        spawn_tcp_proxy(
            &tokio::runtime::Handle::current(),
            addr,
            addr,
            from_rx,
            to_tx,
            Arc::new(SharedState::new(4)),
            Arc::new(NetworkPolicy::default()),
            Arc::new(make_plain_http_secret(
                "$MSB_UNUSED",
                "unused-secret-value",
                false,
            )),
            None,
            false,
            Arc::new(ProxyConnectState::new()),
            None,
        );

        let greeting = to_rx.recv().await.unwrap();
        assert_eq!(greeting, b"binary server-first greeting"[..]);

        // `BINARY3` is deliberately a valid HTTP token followed by a space,
        // but the control bytes make this an invalid HTTP request line.
        let first_flight = Bytes::from_static(b"BINARY3 v1\x00\x01opaque request");
        from_tx.send(first_flight.clone()).await.unwrap();
        drop(from_tx);

        let wire = tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("proxy did not finish forwarding the client first flight")
            .unwrap();
        assert_eq!(wire, first_flight);
    }

    #[tokio::test]
    async fn plain_http_substitutes_placeholder_when_host_arrives_in_second_segment() {
        // Host header split across TCP segments — classify_first_flight must keep
        // reading until \r\n\r\n before extract_http_host is called.
        let (addr, sink) = spawn_sink().await;
        let secrets = make_plain_http_secret("$MSB_KEY", "real-secret-value", false);

        let (from_tx, from_rx) = mpsc::channel::<Bytes>(8);
        let (to_tx, _to_rx) = mpsc::channel::<Bytes>(8);
        let proxy_connect = Arc::new(ProxyConnectState::new());

        from_tx
            .send(Bytes::from_static(b"GET /api HTTP/1.1\r\n"))
            .await
            .unwrap();
        from_tx
            .send(Bytes::from_static(
                b"Host: example.com\r\nAuthorization: Bearer $MSB_KEY\r\n\r\n",
            ))
            .await
            .unwrap();
        drop(from_tx);

        TcpProxy::new(
            None,
            addr,
            UpstreamTcpTarget::direct(addr),
            from_rx,
            to_tx,
            Arc::new(SharedState::new(4)),
            Arc::new(NetworkPolicy::default()),
            SecretsHandle::new(secrets),
            None,
            false,
            proxy_connect,
            None,
            tokio::sync::watch::channel(None).1,
        )
        .try_run()
        .await
        .unwrap();

        let wire = String::from_utf8(sink.await.unwrap()).unwrap();
        assert!(wire.contains("real-secret-value"), "got: {wire:?}");
        assert!(!wire.contains("$MSB_KEY"), "got: {wire:?}");
    }

    #[tokio::test]
    async fn plain_http_passthrough_handles_a_host_in_split_headers() {
        // A default (require_tls_identity = true) host-bound secret is never substituted over plain
        // HTTP. Explicit passthrough allows its placeholder to remain unchanged even when the Host
        // arrives in a later segment than the request line.
        let (addr, sink) = spawn_sink().await;

        let shared = SharedState::new(4);
        shared.cache_resolved_hostname(
            "example.com",
            ResolvedHostnameFamily::Ipv4,
            ["127.0.0.1".parse::<IpAddr>().unwrap()],
            StdDuration::from_secs(60),
        );

        let secrets = SecretsConfig {
            secrets: vec![SecretEntry {
                env_var: "API_KEY".into(),
                value: zeroize::Zeroizing::new("real-secret-value".into()),
                source: None,
                placeholder: "$MSB_KEY".into(),
                allowed_hosts: vec![HostPattern::Exact("example.com".into())],
                substitution: SecretSubstitution {
                    headers: true,
                    header_fields: Vec::new(),
                    query: false,
                    body: false,
                },
                passthrough_hosts: vec![HostPattern::Exact("example.com".into())],
                violation_action: None,
                require_tls_identity: true,
            }],
            ..Default::default()
        };

        let (from_tx, from_rx) = mpsc::channel::<Bytes>(8);
        let (to_tx, _to_rx) = mpsc::channel::<Bytes>(8);
        let proxy_connect = Arc::new(ProxyConnectState::new());

        from_tx
            .send(Bytes::from_static(b"GET /api HTTP/1.1\r\n"))
            .await
            .unwrap();
        from_tx
            .send(Bytes::from_static(
                b"Host: example.com\r\nAuthorization: Bearer $MSB_KEY\r\n\r\n",
            ))
            .await
            .unwrap();
        drop(from_tx);

        TcpProxy::new(
            None,
            addr,
            UpstreamTcpTarget::direct(addr),
            from_rx,
            to_tx,
            Arc::new(shared),
            Arc::new(NetworkPolicy::default()),
            SecretsHandle::new(secrets),
            None,
            false,
            proxy_connect,
            None,
            tokio::sync::watch::channel(None).1,
        )
        .try_run()
        .await
        .unwrap();

        let wire = String::from_utf8(sink.await.unwrap()).unwrap();
        assert!(
            wire.contains("Host: example.com"),
            "request must reach the allowed host, got: {wire:?}"
        );
        assert!(
            wire.contains("$MSB_KEY"),
            "placeholder must be forwarded unchanged for a require_tls_identity secret, got: {wire:?}"
        );
        assert!(
            !wire.contains("real-secret-value"),
            "secret must never be substituted over plain HTTP, got: {wire:?}"
        );
    }

    #[tokio::test]
    async fn plain_http_substitutes_placeholder_in_first_flight() {
        let (addr, sink) = spawn_sink().await;

        let request =
            b"GET /api HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer $MSB_KEY\r\n\r\n"
                .to_vec();
        let secrets = make_plain_http_secret("$MSB_KEY", "real-secret-value", false);

        let wire =
            String::from_utf8(relay_through_proxy(request, secrets, sink, addr).await).unwrap();
        assert!(
            wire.contains("real-secret-value"),
            "real value must reach server, got: {wire:?}"
        );
        assert!(
            !wire.contains("$MSB_KEY"),
            "placeholder must not reach server, got: {wire:?}"
        );
    }

    #[tokio::test]
    async fn plain_http_no_substitution_when_require_tls_identity_true() {
        let (addr, sink) = spawn_sink().await;

        let request =
            b"GET /api HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer $MSB_KEY\r\n\r\n"
                .to_vec();
        let mut secrets = make_plain_http_secret("$MSB_KEY", "real-secret-value", true);
        secrets.secrets[0].passthrough_hosts = vec![HostPattern::Any];

        let wire =
            String::from_utf8_lossy(&relay_through_proxy(request, secrets, sink, addr).await)
                .into_owned();
        assert!(
            wire.contains("$MSB_KEY"),
            "placeholder must be forwarded unchanged when require_tls_identity=true, got: {wire:?}"
        );
        assert!(
            !wire.contains("real-secret-value"),
            "real value must not leak when require_tls_identity=true, got: {wire:?}"
        );
    }

    #[tokio::test]
    async fn plain_http_large_body_forwarded_verbatim_in_relay_loop() {
        // Body arrives in a separate segment after headers — flows through the relay
        // loop, not the peek path. Ensures no bytes are dropped and header substitution
        // still happens.
        let (addr, sink) = spawn_sink().await;
        let secrets = make_plain_http_secret("$MSB_KEY", "real-value", false);

        let body = "x".repeat(32_000);
        let header = format!(
            "POST /upload HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer $MSB_KEY\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );

        let (from_tx, from_rx) = mpsc::channel::<Bytes>(8);
        let (to_tx, _to_rx) = mpsc::channel::<Bytes>(8);
        let proxy_connect = Arc::new(ProxyConnectState::new());

        from_tx
            .send(Bytes::from(header.into_bytes()))
            .await
            .unwrap();
        from_tx
            .send(Bytes::from(body.clone().into_bytes()))
            .await
            .unwrap();
        drop(from_tx);

        TcpProxy::new(
            None,
            addr,
            UpstreamTcpTarget::direct(addr),
            from_rx,
            to_tx,
            Arc::new(SharedState::new(4)),
            Arc::new(NetworkPolicy::default()),
            SecretsHandle::new(secrets),
            None,
            false,
            proxy_connect,
            None,
            tokio::sync::watch::channel(None).1,
        )
        .try_run()
        .await
        .unwrap();

        let wire = String::from_utf8_lossy(&sink.await.unwrap()).into_owned();
        assert!(wire.contains(&body), "got {} bytes", wire.len());
        assert!(!wire.contains("$MSB_KEY"), "got: {wire:?}");
    }

    #[tokio::test]
    async fn full_guest_reply_channel_does_not_stall_guest_to_server_forwarding() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let reply_payload = vec![b'R'; 400 * 1024];
        let upload_chunks = 50usize;
        let chunk_len = 1024usize;
        let expected_upload_len = upload_chunks * chunk_len;

        let (reply_sent_tx, reply_sent_rx) = tokio::sync::oneshot::channel::<()>();
        let (upload_done_tx, upload_done_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();

        let server_reply = reply_payload.clone();
        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (mut rx, mut tx) = stream.into_split();

            let writer = tokio::spawn(async move {
                tx.write_all(&server_reply).await.unwrap();
                tx.shutdown().await.unwrap();
                let _ = reply_sent_tx.send(());
            });

            let mut received = Vec::with_capacity(expected_upload_len);
            let mut buf = [0u8; 4096];
            while received.len() < expected_upload_len {
                let n = rx.read(&mut buf).await.unwrap();
                assert!(n > 0, "server saw early EOF after {} bytes", received.len());
                received.extend_from_slice(&buf[..n]);
            }
            let _ = upload_done_tx.send(received);
            writer.await.unwrap();
        });

        let (from_tx, from_rx) = mpsc::channel::<Bytes>(64);
        let (to_tx, mut to_rx) = mpsc::channel::<Bytes>(1);
        let proxy_connect = Arc::new(ProxyConnectState::new());

        let proxy_task = tokio::spawn(async move {
            TcpProxy::new(
                None,
                addr,
                UpstreamTcpTarget::direct(addr),
                from_rx,
                to_tx,
                Arc::new(SharedState::new(4)),
                Arc::new(NetworkPolicy::default()),
                SecretsHandle::new(SecretsConfig::default()),
                None,
                false,
                proxy_connect,
                None,
                tokio::sync::watch::channel(None).1,
            )
            .try_run()
            .await
            .unwrap();
        });

        // Wait until the bounded guest reply channel is actually full.
        tokio::time::timeout(Duration::from_secs(2), async {
            while to_rx.is_empty() {
                tokio::task::yield_now().await;
            }
            // Give the proxy task a brief chance to read a second server chunk
            // and block on the full guest reply channel.
            tokio::time::sleep(Duration::from_millis(50)).await;
        })
        .await
        .expect("server reply should fill the bounded guest channel");

        // Send a multi-chunk guest upload while leaving `to_rx` completely unread.
        let mut expected_upload = Vec::with_capacity(expected_upload_len);
        for i in 0..upload_chunks {
            let chunk = vec![(i % 251) as u8; chunk_len];
            expected_upload.extend_from_slice(&chunk);
            from_tx.send(Bytes::from(chunk)).await.unwrap();
        }

        // Guest-to-server forwarding must complete even though the guest has not
        // drained the earlier server reply yet.
        let received_upload = tokio::time::timeout(Duration::from_secs(2), upload_done_rx)
            .await
            .expect("guest-to-server upload stalled while guest reply channel was full")
            .unwrap();
        assert_eq!(received_upload, expected_upload);

        // Now drain the server reply and verify all bytes arrive intact.
        drop(from_tx);
        let received_reply = tokio::time::timeout(Duration::from_secs(5), async {
            let mut received_reply = Vec::with_capacity(reply_payload.len());
            while let Some(chunk) = to_rx.recv().await {
                received_reply.extend_from_slice(&chunk);
            }
            received_reply
        })
        .await
        .expect("draining server reply after upload timed out");
        assert_eq!(received_reply, reply_payload);

        tokio::time::timeout(Duration::from_secs(5), async {
            let _ = reply_sent_rx.await;
            proxy_task.await.unwrap();
            server_task.await.unwrap();
        })
        .await
        .expect("proxy and server tasks did not finish after reply drain");
    }
}
