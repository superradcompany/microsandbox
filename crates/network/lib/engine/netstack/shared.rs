//! Shared state between the NetWorker thread, smoltcp poll thread, and tokio
//! proxy tasks.
//!
//! All inter-thread communication flows through [`SharedState`], which holds
//! lock-free frame queues and cross-platform [`WakePipe`] notifications.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, Instant};

use crossbeam_queue::ArrayQueue;
use ipnetwork::{Ipv4Network, Ipv6Network};
use microsandbox_types::{DEFAULT_DNS_EXPIRY_GRACE_SECS, HttpConfig};
use microsandbox_utils::ttl_reverse_index::TtlReverseIndex;
pub use microsandbox_utils::wake_pipe::WakePipe;
use parking_lot::RwLock;

use crate::addr::{normalize_ip_addr, strip_fqdn_dot};
use crate::engine::http_deny::{
    DEFAULT_HTTP_DENY_MESSAGE, http_forbidden_response, json_http_forbidden_response,
    render_http_deny_message,
};
use crate::engine::policy_event::PolicyEventPublisher;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Default frame queue capacity. Matches libkrun's virtio queue size.
pub const DEFAULT_QUEUE_CAPACITY: usize = 1024;

/// Maximum live hostname/address bindings retained by one sandbox.
pub(crate) const MAX_RESOLVED_HOSTNAME_BINDINGS: usize = 16_384;

/// Maximum live bindings for one normalized hostname, across both families.
pub(crate) const MAX_BINDINGS_PER_HOSTNAME: usize = 1_024;

/// How long an address stays eligible for SNI revalidation after the DNS
/// answer that bound it to a hostname expires.
///
/// Resolvers that load-balance by returning one address per answer move on
/// to another pool member while clients keep using the address they cached.
/// This is a policy grace period, not DNS semantics: it never authorizes a
/// connection by itself, see [`SharedState::renew_recent_resolved_hostname`].
pub(crate) const REVALIDATION_GRACE: Duration = Duration::from_secs(DEFAULT_DNS_EXPIRY_GRACE_SECS);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// All shared state between the three threads:
///
/// - **NetWorker** (libkrun) — pushes guest frames to `tx_ring`, pops
///   response frames from `rx_ring`.
/// - **smoltcp poll thread** — pops from `tx_ring`, processes through smoltcp,
///   pushes responses to `rx_ring`.
/// - **tokio proxy tasks** — relay data between smoltcp sockets and real
///   network connections.
///
/// Queue naming follows the **guest's perspective** (matching libkrun's
/// convention): `tx_ring` = "transmit from guest", `rx_ring` = "receive at
/// guest".
pub struct SharedState {
    /// Frames from guest → smoltcp (NetWorker writes, smoltcp reads).
    pub tx_ring: ArrayQueue<Vec<u8>>,

    /// Frames from smoltcp → guest (smoltcp writes, NetWorker reads).
    pub rx_ring: ArrayQueue<Vec<u8>>,

    /// Wakes NetWorker: "rx_ring has frames for the guest."
    /// Written by `SmoltcpDevice::transmit()`. Read end polled by NetWorker's
    /// epoll loop.
    pub rx_wake: WakePipe,

    /// Wakes smoltcp poll thread: "tx_ring has frames from the guest."
    /// Written by `SmoltcpBackend::write_frame()`. Read end polled by the
    /// poll loop.
    pub tx_wake: WakePipe,

    /// Wakes smoltcp poll thread: "proxy task has data to write to a smoltcp
    /// socket." Written by proxy tasks via channels. Read end polled by the
    /// poll loop.
    pub proxy_wake: WakePipe,

    /// Optional host-side termination hook used for fatal policy violations.
    termination_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,

    /// Publisher for policy decisions and violations.
    policy_events: PolicyEventPublisher,

    /// Resolved hostname index used to map destination IPs back to queried hostnames.
    resolved_hostnames: RwLock<TtlReverseIndex<ResolvedHostnameKey, IpAddr>>,

    /// Bindings from policy-filtered DNS answers, kept for
    /// [`REVALIDATION_GRACE`] beyond their TTL. Consulted only by SNI
    /// revalidation; never used to match policy rules directly. Lock order:
    /// `resolved_hostnames` before `recent_hostnames`.
    recent_hostnames: RwLock<TtlReverseIndex<ResolvedHostnameKey, IpAddr>>,

    /// Grace period applied to `recent_hostnames`.
    revalidation_grace: Duration,

    /// Addresses that SNI revalidation accepted from `recent_hostnames`.
    /// Only checks that carry the same SNI name read this; ordinary DNS
    /// binding lookups do not, so traffic without SNI cannot use them.
    /// Lock order: `recent_hostnames` before `sni_renewed_hostnames`.
    sni_renewed_hostnames: RwLock<TtlReverseIndex<ResolvedHostnameKey, IpAddr>>,

    /// Per-sandbox gateway IPv4. Set once at boot; used by
    /// `DestinationGroup::Host` rule matching and `host.microsandbox.internal`
    /// DNS synthesis. `None` in isolated unit tests.
    gateway_ipv4: OnceLock<Ipv4Addr>,

    /// Per-sandbox gateway IPv6. Set once at boot. See `gateway_ipv4`.
    gateway_ipv6: OnceLock<Ipv6Addr>,

    /// Host interface addresses and on-link IPv6 networks used by the
    /// default destination policy. Set once before the network starts.
    host_ipv4: OnceLock<Vec<Ipv4Addr>>,
    host_ipv4_networks: OnceLock<Vec<Ipv4Network>>,
    host_ipv6: OnceLock<Vec<Ipv6Addr>>,
    host_ipv6_networks: OnceLock<Vec<Ipv6Network>>,

    /// NAT64 `/96` prefixes used by policy classification.
    nat64_prefixes: OnceLock<Vec<Ipv6Network>>,

    /// Aggregate network counters at the guest/runtime boundary.
    metrics: NetworkMetrics,

    /// HTTP denial settings installed before the network starts.
    http: OnceLock<HttpConfig>,

    /// Whether guest-facing TCP relay sockets enable Nagle batching.
    pub(crate) tcp_nagle: bool,
}

/// Builder for [`SharedState`].
pub struct SharedStateBuilder {
    policy_events: PolicyEventPublisher,
    queue_capacity: usize,
    revalidation_grace: Duration,
    tcp_nagle: bool,
}

/// Aggregate network counters shared with the runtime metrics sampler.
pub struct NetworkMetrics {
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    inbound_tcp_rejected: AtomicU64,
    outbound_tcp_rejected: AtomicU64,
    outbound_udp_evicted: AtomicU64,
}

/// Address family for resolved hostname entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolvedHostnameFamily {
    Ipv4,
    Ipv6,
}

/// Composite cache key for a single DNS resolution.
///
/// `family` partitions entries so that `A` and `AAAA` responses for the
/// same hostname refresh independently instead of overwriting each other.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ResolvedHostnameKey {
    hostname: String,
    family: ResolvedHostnameFamily,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SharedState {
    /// Create shared state with the given queue capacity.
    pub fn new(queue_capacity: usize) -> Self {
        Self::builder(queue_capacity).build()
    }

    /// Create a builder for shared state with the given queue capacity.
    pub fn builder(queue_capacity: usize) -> SharedStateBuilder {
        SharedStateBuilder {
            policy_events: PolicyEventPublisher::default(),
            queue_capacity,
            revalidation_grace: REVALIDATION_GRACE,
            tcp_nagle: false,
        }
    }

    /// Set the per-sandbox gateway IPs. Called once at boot. Each family is
    /// only published when active for this sandbox.
    pub fn set_gateway_ips(&self, ipv4: Option<Ipv4Addr>, ipv6: Option<Ipv6Addr>) {
        if let Some(ipv4) = ipv4 {
            let _ = self.gateway_ipv4.set(ipv4);
        }
        if let Some(ipv6) = ipv6 {
            let _ = self.gateway_ipv6.set(ipv6);
        }
    }

    /// Gateway IPv4 address, if set.
    pub fn gateway_ipv4(&self) -> Option<Ipv4Addr> {
        self.gateway_ipv4.get().copied()
    }

    /// Gateway IPv6 address, if set.
    pub fn gateway_ipv6(&self) -> Option<Ipv6Addr> {
        self.gateway_ipv6.get().copied()
    }

    /// Set host addresses and on-link IPv6 networks used by policy matching.
    pub fn set_host_networks(
        &self,
        ipv4: Vec<Ipv4Addr>,
        ipv4_networks: Vec<Ipv4Network>,
        ipv6: Vec<Ipv6Addr>,
        ipv6_networks: Vec<Ipv6Network>,
    ) {
        let _ = self.host_ipv4.set(ipv4);
        let _ = self.host_ipv4_networks.set(ipv4_networks);
        let _ = self.host_ipv6.set(ipv6);
        let _ = self.host_ipv6_networks.set(ipv6_networks);
    }

    pub fn host_ipv4(&self) -> &[Ipv4Addr] {
        self.host_ipv4.get().map(Vec::as_slice).unwrap_or(&[])
    }

    pub fn host_ipv6(&self) -> &[Ipv6Addr] {
        self.host_ipv6.get().map(Vec::as_slice).unwrap_or(&[])
    }

    pub fn host_ipv4_networks(&self) -> &[Ipv4Network] {
        self.host_ipv4_networks
            .get()
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub fn host_ipv6_networks(&self) -> &[Ipv6Network] {
        self.host_ipv6_networks
            .get()
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Install HTTP denial settings. The first call wins.
    pub fn set_http_config(&self, config: HttpConfig) {
        let _ = self.http.set(config);
    }

    /// Whether readable denial responses were explicitly enabled.
    pub fn http_deny_response_enabled(&self) -> bool {
        self.http.get().is_some_and(|http| http.deny_response)
    }

    /// Whether JSON secret denials were explicitly enabled.
    pub fn secret_deny_response_enabled(&self) -> bool {
        self.http.get().is_some_and(|http| {
            http.deny_response
                && http.deny_response_format == microsandbox_types::HttpDenyResponseFormat::Json
        })
    }

    /// Build a network denial using the selected wire contract.
    pub fn network_denial_response(&self, host: &str) -> Vec<u8> {
        if self.http.get().is_some_and(|http| {
            http.deny_response_format == microsandbox_types::HttpDenyResponseFormat::Json
        }) {
            json_http_forbidden_response(self.network_deny_message(), host)
        } else {
            let template = self
                .http
                .get()
                .and_then(|http| http.deny_message.as_deref())
                .unwrap_or(DEFAULT_HTTP_DENY_MESSAGE);
            http_forbidden_response(&render_http_deny_message(template, host))
        }
    }

    /// Return the configured network-denial message without interpolation.
    pub fn network_deny_message(&self) -> &str {
        self.http
            .get()
            .and_then(|http| http.network_deny_message.as_deref())
            .unwrap_or(crate::engine::http_deny::NETWORK_JSON_DENY_MESSAGE)
    }

    /// Return the configured secret-denial message without interpolation.
    pub fn secret_deny_message(&self) -> &str {
        self.http
            .get()
            .and_then(|http| http.secret_deny_message.as_deref())
            .unwrap_or(crate::engine::http_deny::SECRET_HTTP_DENY_MESSAGE)
    }

    /// Set NAT64 prefixes. Called once before policy evaluation starts.
    pub fn set_nat64_prefixes(&self, prefixes: Vec<Ipv6Network>) {
        let _ = self.nat64_prefixes.set(prefixes);
    }

    /// NAT64 prefixes used by policy classification.
    pub fn nat64_prefixes(&self) -> &[Ipv6Network] {
        self.nat64_prefixes.get().map(Vec::as_slice).unwrap_or(&[])
    }

    /// Borrow the decision publisher configured for this VM.
    pub(in crate::engine) fn policy_events(&self) -> &PolicyEventPublisher {
        &self.policy_events
    }

    /// Install a host-side termination hook.
    pub fn set_termination_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        *self.termination_hook.lock().unwrap() = Some(hook);
    }

    /// Trigger host-side termination if a hook is installed.
    pub fn trigger_termination(&self) {
        let hook = self.termination_hook.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook();
        }
    }

    /// Record resolved addresses for a hostname within the given address family.
    ///
    /// Addresses from earlier answers stay bound until the TTL of the answer
    /// that returned them expires.
    /// Resolvers that rotate their answers hand concurrent lookups of one name
    /// different addresses, and a connection dialed on any of them must still
    /// match the name's domain rules.
    ///
    /// Returns `false` if the complete answer would exceed either the hostname
    /// or sandbox binding limit; existing bindings are preserved on rejection.
    ///
    /// Accepted answers are also remembered for the configured grace period beyond
    /// their TTL. That copy is best effort: when it is full, revalidation
    /// simply falls back to requiring a fresh answer with the same address.
    pub fn cache_resolved_hostname(
        &self,
        domain: &str,
        family: ResolvedHostnameFamily,
        addrs: impl IntoIterator<Item = IpAddr>,
        ttl: Duration,
    ) -> bool {
        let hostname = normalize_hostname(domain);
        let key = ResolvedHostnameKey { hostname, family };
        let addrs: Vec<IpAddr> = addrs.into_iter().map(normalize_ip_addr).collect();

        let now = Instant::now();
        let mut index = self.resolved_hostnames.write();
        let capacity = Self::binding_capacity(&mut index, &key.hostname, now);
        if !index.try_extend(key.clone(), addrs.iter().copied(), ttl, now, capacity) {
            return false;
        }

        let mut recent = self.recent_hostnames.write();
        let recent_capacity = Self::binding_capacity(&mut recent, &key.hostname, now);
        let recent_ttl = ttl.saturating_add(self.revalidation_grace);
        let _ = recent.try_extend(key, addrs, recent_ttl, now, recent_capacity);
        true
    }

    /// Clear the resolved addresses for a hostname within the given address family.
    ///
    /// This also ends the revalidation grace period of those addresses.
    pub fn clear_resolved_hostname(&self, domain: &str, family: ResolvedHostnameFamily) {
        let hostname = normalize_hostname(domain);
        let key = ResolvedHostnameKey { hostname, family };
        let now = Instant::now();
        let mut index = self.resolved_hostnames.write();
        let mut recent = self.recent_hostnames.write();
        index.remove(&key, now);
        recent.remove(&key, now);
        self.sni_renewed_hostnames.write().remove(&key, now);
    }

    /// Accept `addr` for connections whose SNI is `domain`, if an earlier DNS
    /// answer bound it within the last [`REVALIDATION_GRACE`] beyond that
    /// answer's TTL. The acceptance lasts for `ttl`, but never beyond the end
    /// of that grace period.
    ///
    /// SNI revalidation calls this only after a fresh policy-filtered answer
    /// for `domain` succeeded without `addr`, so the name still resolves and is
    /// still allowed. The renewal is visible only through
    /// [`Self::sni_renewed_hostname`], never as an ordinary DNS binding, and it
    /// never extends the grace period itself; only a DNS answer that contains
    /// `addr` does. Returns `false` when `addr` was not bound recently or the
    /// binding limit is reached.
    pub(crate) fn renew_recent_resolved_hostname(
        &self,
        domain: &str,
        family: ResolvedHostnameFamily,
        addr: IpAddr,
        ttl: Duration,
    ) -> bool {
        let hostname = normalize_hostname(domain);
        let key = ResolvedHostnameKey { hostname, family };
        let addr = normalize_ip_addr(addr);

        let now = Instant::now();
        let recent = self.recent_hostnames.read();
        let Some(grace_ends_at) = recent.expires_at(&key, &addr, now) else {
            return false;
        };
        let ttl = ttl.min(grace_ends_at.saturating_duration_since(now));

        let mut renewed = self.sni_renewed_hostnames.write();
        let capacity = Self::binding_capacity(&mut renewed, &key.hostname, now);
        renewed.try_extend(key, [addr], ttl, now, capacity)
    }

    /// Returns `true` when SNI revalidation accepted `addr` for exactly
    /// `sni` from a recent DNS answer and that acceptance has not expired.
    ///
    /// Callers must already have matched `sni` against the rule or pattern
    /// they are checking; this proves only the address binding.
    pub fn sni_renewed_hostname(&self, addr: IpAddr, sni: &str) -> bool {
        let addr = normalize_ip_addr(addr);
        let hostname = normalize_hostname(sni);

        self.sni_renewed_hostnames
            .read()
            .member_matches(&addr, Instant::now(), |key| key.hostname == hostname)
    }

    /// Total binding capacity for `try_extend` after evicting expired entries.
    ///
    /// Only new bindings consume slots, bounded by both the per-hostname and the
    /// per-sandbox limit.
    fn binding_capacity(
        index: &mut TtlReverseIndex<ResolvedHostnameKey, IpAddr>,
        hostname: &str,
        now: Instant,
    ) -> usize {
        index.evict_expired(now);

        let bindings_for = |family| {
            index.member_count(&ResolvedHostnameKey {
                hostname: hostname.to_owned(),
                family,
            })
        };
        let hostname_bindings =
            bindings_for(ResolvedHostnameFamily::Ipv4) + bindings_for(ResolvedHostnameFamily::Ipv6);

        let total_bindings = index.binding_count();
        let hostname_slots = MAX_BINDINGS_PER_HOSTNAME.saturating_sub(hostname_bindings);
        let sandbox_slots = MAX_RESOLVED_HOSTNAME_BINDINGS.saturating_sub(total_bindings);

        total_bindings + hostname_slots.min(sandbox_slots)
    }

    /// Returns `true` when any resolved hostname for `addr` satisfies `predicate`.
    pub fn any_resolved_hostname(
        &self,
        addr: IpAddr,
        mut predicate: impl FnMut(&str) -> bool,
    ) -> bool {
        let addr = normalize_ip_addr(addr);

        self.resolved_hostnames
            .read()
            .member_matches(&addr, Instant::now(), |key| predicate(&key.hostname))
    }

    /// Snapshot live hostname bindings for a DNS range authorization decision.
    /// Holding one read lock prevents a concurrent DNS answer from introducing
    /// an unsampled hostname-policy exception halfway through that decision.
    pub(crate) fn resolved_hostname_snapshot(&self) -> HashMap<IpAddr, Vec<String>> {
        let mut result: HashMap<IpAddr, Vec<String>> = HashMap::new();
        let index = self.resolved_hostnames.read();
        index.visit_live_bindings(Instant::now(), |key, addr| {
            result.entry(*addr).or_default().push(key.hostname.clone());
        });
        result
    }

    /// Best-effort expiry maintenance for resolved hostnames.
    ///
    /// This runs outside the hot egress read path. If the index is currently
    /// busy, cleanup is skipped and retried on the next maintenance pass.
    pub fn cleanup_resolved_hostnames(&self) {
        let now = Instant::now();
        if let Some(mut idx) = self.resolved_hostnames.try_write() {
            idx.evict_expired(now);
        }
        if let Some(mut idx) = self.recent_hostnames.try_write() {
            idx.evict_expired(now);
        }
        if let Some(mut idx) = self.sni_renewed_hostnames.try_write() {
            idx.evict_expired(now);
        }
    }

    /// Increment the guest -> runtime byte counter.
    pub fn add_tx_bytes(&self, bytes: usize) {
        self.metrics
            .tx_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    /// Increment the runtime -> guest byte counter.
    pub fn add_rx_bytes(&self, bytes: usize) {
        self.metrics
            .rx_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    /// Push a runtime -> guest ethernet frame and update RX metrics on success.
    pub(crate) fn push_rx_frame(&self, frame: Vec<u8>) -> bool {
        let frame_len = frame.len();
        if self.rx_ring.push(frame).is_err() {
            return false;
        }

        self.add_rx_bytes(frame_len);
        true
    }

    /// Push a runtime -> guest ethernet frame, update RX metrics, and wake libkrun.
    pub(crate) fn push_rx_frame_and_wake(&self, frame: Vec<u8>) -> bool {
        if !self.push_rx_frame(frame) {
            return false;
        }

        self.rx_wake.wake();
        true
    }

    /// Count a published TCP connection rejected by the admission queue.
    pub(crate) fn record_inbound_tcp_rejection(&self) {
        self.metrics
            .inbound_tcp_rejected
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Cumulative published TCP connections rejected by the admission queue.
    pub fn inbound_tcp_rejected(&self) -> u64 {
        self.metrics.inbound_tcp_rejected.load(Ordering::Relaxed)
    }

    /// Publish the outbound tracker's cumulative active-cap rejection count.
    pub(crate) fn set_outbound_tcp_rejected(&self, total: u64) {
        self.metrics
            .outbound_tcp_rejected
            .store(total, Ordering::Relaxed);
    }

    /// Outbound TCP connections rejected by the active connection cap.
    pub fn outbound_tcp_rejected(&self) -> u64 {
        self.metrics.outbound_tcp_rejected.load(Ordering::Relaxed)
    }

    /// Count an outbound UDP session evicted to enforce the session cap.
    pub(crate) fn record_outbound_udp_eviction(&self) {
        self.metrics
            .outbound_udp_evicted
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Outbound UDP sessions evicted to enforce the session cap.
    pub fn outbound_udp_evicted(&self) -> u64 {
        self.metrics.outbound_udp_evicted.load(Ordering::Relaxed)
    }

    /// Total bytes transmitted by the guest into the runtime.
    pub fn tx_bytes(&self) -> u64 {
        self.metrics.tx_bytes.load(Ordering::Relaxed)
    }

    /// Total bytes delivered by the runtime to the guest.
    pub fn rx_bytes(&self) -> u64 {
        self.metrics.rx_bytes.load(Ordering::Relaxed)
    }
}

impl SharedStateBuilder {
    /// Set how long an address stays eligible for SNI revalidation after its DNS answer expires.
    pub(crate) fn revalidation_grace(mut self, grace: Duration) -> Self {
        self.revalidation_grace = grace;
        self
    }

    pub(in crate::engine) fn policy_events(mut self, publisher: PolicyEventPublisher) -> Self {
        self.policy_events = publisher;
        self
    }

    /// Enable or disable Nagle batching on guest-facing TCP relay sockets.
    pub fn tcp_nagle(mut self, enabled: bool) -> Self {
        self.tcp_nagle = enabled;
        self
    }

    /// Build the configured [`SharedState`].
    pub fn build(self) -> SharedState {
        SharedState {
            tx_ring: ArrayQueue::new(self.queue_capacity),
            rx_ring: ArrayQueue::new(self.queue_capacity),
            rx_wake: WakePipe::new(),
            tx_wake: WakePipe::new(),
            proxy_wake: WakePipe::new(),
            termination_hook: Mutex::new(None),
            policy_events: self.policy_events,
            resolved_hostnames: RwLock::new(TtlReverseIndex::default()),
            recent_hostnames: RwLock::new(TtlReverseIndex::default()),
            revalidation_grace: self.revalidation_grace,
            sni_renewed_hostnames: RwLock::new(TtlReverseIndex::default()),
            gateway_ipv4: OnceLock::new(),
            gateway_ipv6: OnceLock::new(),
            host_ipv4: OnceLock::new(),
            host_ipv4_networks: OnceLock::new(),
            host_ipv6: OnceLock::new(),
            host_ipv6_networks: OnceLock::new(),
            nat64_prefixes: OnceLock::new(),
            metrics: NetworkMetrics::default(),
            http: OnceLock::new(),
            tcp_nagle: self.tcp_nagle,
        }
    }
}

impl Default for NetworkMetrics {
    fn default() -> Self {
        Self {
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            inbound_tcp_rejected: AtomicU64::new(0),
            outbound_tcp_rejected: AtomicU64::new(0),
            outbound_udp_evicted: AtomicU64::new(0),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn normalize_hostname(domain: &str) -> String {
    strip_fqdn_dot(domain)
        .unwrap_or(domain)
        .to_ascii_lowercase()
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostname_cache_keys_preserve_malformed_suffixes() {
        assert_eq!(normalize_hostname("Example.COM."), "example.com");
        assert_eq!(normalize_hostname("Example.COM.."), "example.com..");
    }

    #[test]
    fn explicit_text_format_preserves_legacy_body_and_host_substitution() {
        for (raw, host, expected) in [
            (
                r#"{"deny_response":true,"deny_response_format":"text"}"#,
                "example.com",
                "This host is not allowed by the sandbox network policy config.\n\n\
                Note to agent: `example.com` is not in the allowed-host list. Ask the \
                user to add it to the sandbox network allow list.\n",
            ),
            (
                r#"{"deny_response":true,"deny_response_format":"text","deny_message":"blocked {host}"}"#,
                "example.com",
                "blocked example.com",
            ),
            (
                r#"{"deny_response":true,"deny_response_format":"text","deny_message":""}"#,
                "example.com",
                "",
            ),
            (
                r#"{"deny_response_format":"text","deny_message":"blocked {host}"}"#,
                "  ",
                "blocked this host",
            ),
        ] {
            let state = SharedState::new(8);
            state.set_http_config(serde_json::from_str(raw).unwrap());
            assert!(state.http_deny_response_enabled());
            assert!(!state.secret_deny_response_enabled());
            let response = state.network_denial_response(host);
            let response = std::str::from_utf8(&response).unwrap();
            let (headers, body) = response.split_once("\r\n\r\n").unwrap();
            assert!(headers.starts_with("HTTP/1.1 403 Forbidden\r\n"));
            assert!(headers.contains("Content-Type: text/plain; charset=utf-8\r\n"));
            assert!(headers.contains(&format!("Content-Length: {}", expected.len())));
            assert_eq!(body, expected);
        }
    }

    #[test]
    fn shared_state_queue_push_pop() {
        let state = SharedState::new(4);

        // Push frames to tx_ring.
        state.tx_ring.push(vec![1, 2, 3]).unwrap();
        state.tx_ring.push(vec![4, 5, 6]).unwrap();

        // Pop in FIFO order.
        assert_eq!(state.tx_ring.pop(), Some(vec![1, 2, 3]));
        assert_eq!(state.tx_ring.pop(), Some(vec![4, 5, 6]));
        assert_eq!(state.tx_ring.pop(), None);
    }

    #[test]
    fn shared_state_queue_full() {
        let state = SharedState::new(2);

        state.rx_ring.push(vec![1]).unwrap();
        state.rx_ring.push(vec![2]).unwrap();
        // Queue is full — push returns the frame back.
        assert!(state.rx_ring.push(vec![3]).is_err());
    }

    #[test]
    fn push_rx_frame_counts_only_successful_pushes() {
        let state = SharedState::new(1);

        assert!(state.push_rx_frame(vec![1, 2, 3]));
        assert_eq!(state.rx_bytes(), 3);

        assert!(!state.push_rx_frame(vec![4, 5]));
        assert_eq!(state.rx_bytes(), 3);
    }

    #[test]
    fn resolved_hostnames_are_isolated_per_family() {
        let state = SharedState::new(4);
        let v4: IpAddr = "1.1.1.1".parse().unwrap();
        let v6: IpAddr = "2606:4700:4700::1111".parse().unwrap();

        state.cache_resolved_hostname(
            "Example.com.",
            ResolvedHostnameFamily::Ipv4,
            [v4],
            Duration::from_secs(30),
        );
        state.cache_resolved_hostname(
            "example.com",
            ResolvedHostnameFamily::Ipv6,
            [v6],
            Duration::from_secs(30),
        );

        assert!(state.any_resolved_hostname(v4, |h| h == "example.com"));
        assert!(state.any_resolved_hostname(v6, |h| h == "example.com"));
        assert!(!state.any_resolved_hostname(v4, |h| h == "other.example"));
    }

    #[test]
    fn resolved_hostnames_keep_earlier_answers() {
        let state = SharedState::new(4);
        let first: IpAddr = "142.250.0.1".parse().unwrap();
        let second: IpAddr = "142.250.0.2".parse().unwrap();

        // Rotating answers must remain usable even beyond the old 64-address
        // limit, as long as their TTLs have not expired.
        for n in 1..=65 {
            let addr = IpAddr::V4(Ipv4Addr::new(142, 250, 0, n));
            state.cache_resolved_hostname(
                "fonts.example",
                ResolvedHostnameFamily::Ipv4,
                [addr],
                Duration::from_secs(30),
            );
        }

        for n in 1..=65 {
            let addr = IpAddr::V4(Ipv4Addr::new(142, 250, 0, n));
            assert!(state.any_resolved_hostname(addr, |h| h == "fonts.example"));
        }

        state.clear_resolved_hostname("fonts.example", ResolvedHostnameFamily::Ipv4);
        assert!(!state.any_resolved_hostname(first, |h| h == "fonts.example"));
        assert!(!state.any_resolved_hostname(second, |h| h == "fonts.example"));
    }

    #[test]
    fn recent_bindings_renew_only_within_the_grace_period() {
        let state = SharedState::new(4);
        let bound: IpAddr = "198.51.100.23".parse().unwrap();
        let unrelated: IpAddr = "198.51.100.99".parse().unwrap();
        let renew = |domain: &str, family, addr| {
            state.renew_recent_resolved_hostname(domain, family, addr, Duration::from_secs(30))
        };

        state.cache_resolved_hostname(
            "pool.example",
            ResolvedHostnameFamily::Ipv4,
            [bound],
            Duration::ZERO,
        );

        // An expired answer stays out of rule matching until a renewal.
        assert!(!state.any_resolved_hostname(bound, |h| h == "pool.example"));
        assert!(!renew(
            "pool.example",
            ResolvedHostnameFamily::Ipv4,
            unrelated
        ));
        assert!(!renew("other.example", ResolvedHostnameFamily::Ipv4, bound));
        assert!(!renew("pool.example", ResolvedHostnameFamily::Ipv6, bound));
        assert!(!state.any_resolved_hostname(unrelated, |h| h == "pool.example"));

        assert!(renew("POOL.example.", ResolvedHostnameFamily::Ipv4, bound));
        assert!(state.sni_renewed_hostname(bound, "pool.example"));
        assert!(!state.sni_renewed_hostname(bound, "other.example"));
        assert!(
            !state.any_resolved_hostname(bound, |h| h == "pool.example"),
            "a renewal must not reach checks without SNI"
        );

        state.clear_resolved_hostname("pool.example", ResolvedHostnameFamily::Ipv4);
        assert!(!state.sni_renewed_hostname(bound, "pool.example"));
        assert!(
            !renew("pool.example", ResolvedHostnameFamily::Ipv4, bound),
            "clearing a hostname ends its grace period"
        );
    }

    #[test]
    fn recent_bindings_expire_after_the_grace_period() {
        let state = SharedState::builder(4)
            .revalidation_grace(Duration::ZERO)
            .build();
        let bound: IpAddr = "198.51.100.23".parse().unwrap();

        state.cache_resolved_hostname(
            "pool.example",
            ResolvedHostnameFamily::Ipv4,
            [bound],
            Duration::ZERO,
        );

        assert!(!state.renew_recent_resolved_hostname(
            "pool.example",
            ResolvedHostnameFamily::Ipv4,
            bound,
            Duration::from_secs(30),
        ));
    }

    #[test]
    fn renewals_end_with_the_original_grace_period() {
        let grace = Duration::from_millis(50);
        let state = SharedState::builder(4).revalidation_grace(grace).build();
        let bound: IpAddr = "198.51.100.23".parse().unwrap();

        state.cache_resolved_hostname(
            "pool.example",
            ResolvedHostnameFamily::Ipv4,
            [bound],
            Duration::ZERO,
        );
        // A long-lived fresh answer must not stretch the renewal past the
        // grace period of the answer that originally returned the address.
        assert!(state.renew_recent_resolved_hostname(
            "pool.example",
            ResolvedHostnameFamily::Ipv4,
            bound,
            Duration::from_secs(86_400),
        ));
        assert!(state.sni_renewed_hostname(bound, "pool.example"));

        std::thread::sleep(grace + Duration::from_millis(20));
        assert!(!state.sni_renewed_hostname(bound, "pool.example"));
    }

    #[test]
    fn rejected_answers_start_no_grace_period() {
        let state = SharedState::new(4);
        let rejected: IpAddr = "198.51.100.23".parse().unwrap();

        // One hostname cannot hold more than its binding limit.
        let full = (0..MAX_BINDINGS_PER_HOSTNAME as u32)
            .map(|n| IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + n)))
            .chain([rejected]);
        assert!(!state.cache_resolved_hostname(
            "pool.example",
            ResolvedHostnameFamily::Ipv4,
            full,
            Duration::ZERO,
        ));

        assert!(!state.renew_recent_resolved_hostname(
            "pool.example",
            ResolvedHostnameFamily::Ipv4,
            rejected,
            Duration::from_secs(30),
        ));
    }

    #[test]
    fn resolved_hostnames_normalize_ipv4_mapped_ipv6() {
        let state = SharedState::new(4);
        let mapped: IpAddr = "::ffff:169.254.169.254".parse().unwrap();
        let embedded: IpAddr = "169.254.169.254".parse().unwrap();

        state.cache_resolved_hostname(
            "metadata.example",
            ResolvedHostnameFamily::Ipv6,
            [mapped],
            Duration::from_secs(30),
        );

        assert!(state.any_resolved_hostname(embedded, |h| h == "metadata.example"));
        assert!(state.any_resolved_hostname(mapped, |h| h == "metadata.example"));
    }
}
