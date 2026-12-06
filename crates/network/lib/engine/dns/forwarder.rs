//! Async DNS forwarder: per-query handling with policy-gated upstream.
//!
//! The forwarder is the middle of the data flow: the three proxies
//! ([`super::proxies::udp::UdpProxy`],
//! [`super::proxies::tcp::TcpProxy`],
//! [`super::proxies::dot::DotProxy`]) feed raw query bytes in, the
//! forwarder parses them, applies the configured block list, decides
//! which upstream resolver to use, talks to that upstream, and returns
//! the wire response bytes for the caller to send back to the guest.
//!
//! Upstream selection per query:
//! - If the guest aimed at the sandbox gateway IP (the implicit
//!   "use whatever resolver this network gave me" case), forward via
//!   the operator-configured upstream.
//! - Otherwise the guest explicitly chose a resolver via `@target`.
//!   Consult the network egress policy: if the resolver IP is allowed,
//!   forward there directly; if denied, synthesize NXDOMAIN.
//!
//! Block list and rebind protection apply to every query/response
//! regardless of which path was taken — the host always sees the
//! traffic in the clear and can refuse it. UDP responses that exceed
//! the guest's advertised EDNS buffer are truncated (TC=1) so the stub
//! retries over TCP through the same forwarder.
//!
//! [`DnsInterceptor`]: super::interceptor::DnsInterceptor

use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use futures::StreamExt;
use hickory_net::proto::op::{DnsRequest, Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_net::proto::rr::rdata::{A, AAAA, CNAME};
use hickory_net::proto::rr::{Name, RData, Record, RecordType};
use hickory_net::proto::serialize::binary::{BinDecodable, BinEncodable};
use hickory_net::xfer::DnsHandle;
use tokio::runtime::Handle;
use tokio::sync::{Mutex, OnceCell, OwnedMutexGuard, watch};

use super::client::{Client, build_direct_client, build_tcp_client, build_udp_client};
use super::common::config::NormalizedDnsConfig;
use super::common::transport::Transport;
use super::name_policy::NamePolicy;
#[cfg(not(any(windows, target_os = "linux")))]
use super::nameserver::read_host_dns_config;
use super::nameserver::resolve_nameservers;
#[cfg(target_os = "macos")]
use super::nameserver::{HostDnsConfig, HostDnsWatch};
use super::response_policy::filter_response;
#[cfg(windows)]
use super::windows_resolver::WindowsSystemResolver;
use super::wire_names::expand_names;
use crate::addr::normalize_ip_addr;
use crate::config::DnsConfig;
use crate::dns::Nameserver;
use crate::netstack::{
    poll::GatewayIps,
    shared::{ResolvedHostnameFamily, SharedState},
};
use crate::policy::{Action, DomainName, NetworkPolicy, NetworkPolicyHandle};

#[cfg(target_os = "linux")]
mod linux_resolver;

#[cfg(target_os = "linux")]
use self::linux_resolver::LinuxHostResolver;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Policy grace floor for DNS-derived resolved hostnames.
///
/// This is intentionally **not** DNS semantics. Resolved-hostname
/// lifetimes normally follow the upstream response TTL, but when that
/// TTL is zero we keep the entry alive for a very short window so an
/// immediate connect following a successful DNS lookup does not fail
/// closed before the guest can use the answer.
const RESOLVED_HOSTNAME_MIN_TTL_SECS: u32 = 1;

/// TTL for locally-synthesized `host.microsandbox.internal` answers. Short
/// enough that the guest re-resolves often, long enough to avoid hammering
/// the forwarder on each connection.
const HOST_ALIAS_TTL_SECS: u32 = 60;

/// Retry interval when a watcher or resolver configuration is temporarily unavailable.
#[cfg(target_os = "macos")]
const HOST_DNS_RETRY_INTERVAL: Duration = Duration::from_secs(5);

/// The dynamic store does not report changes to the fallback resolver file.
#[cfg(target_os = "macos")]
const HOST_DNS_FILE_RECHECK_INTERVAL: Duration = Duration::from_secs(30);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Shared handle to the current DNS forwarder across every transport.
///
/// Both the UDP interceptor's per-query tasks and the TCP/53 proxy clone this
/// handle and `await` the forwarder before serving any query. Stays at `None`
/// if upstream init fails; consumers observe that as "drop the query" (UDP) or
/// "close the connection" (TCP).
pub(crate) type DnsForwarderHandle = watch::Receiver<Option<Arc<DnsForwarder>>>;

/// Reconfigures the resolver used by subsequent DNS queries.
#[derive(Clone, Default)]
pub struct DnsConfigHandle {
    active: Arc<OnceLock<Arc<ResolverContext>>>,
}

struct ResolverContext {
    sender: watch::Sender<Option<Arc<DnsForwarder>>>,
    runtime: Handle,
    updates: Arc<Mutex<()>>,
    gateway_ips: Arc<HashSet<IpAddr>>,
    network_policy: NetworkPolicyHandle,
    platform_policy: Option<Arc<NetworkPolicy>>,
    shared: Arc<SharedState>,
    gateway: GatewayIps,
    boot_nameservers: Vec<Nameserver>,
}

pub(crate) struct PreparedResolver {
    context: Arc<ResolverContext>,
    resolver: Arc<DnsForwarder>,
    _update: OwnedMutexGuard<()>,
}

impl PreparedResolver {
    pub(crate) fn publish(self) {
        self.context.sender.send_replace(Some(self.resolver));
    }
}

impl DnsConfigHandle {
    /// Resolve the configured upstream addresses before publishing a new resolver.
    #[cfg(test)]
    async fn replace(&self, config: DnsConfig) -> io::Result<()> {
        self.prepare(config).await?.publish();
        Ok(())
    }

    pub(crate) async fn prepare(&self, config: DnsConfig) -> io::Result<PreparedResolver> {
        let context = self
            .active
            .get()
            .ok_or_else(|| io::Error::other("network has not started"))?
            .clone();
        if context.platform_policy.is_some()
            && (config.nameservers != context.boot_nameservers || !config.rebind_protection)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "multi-tenant DNS requires host nameservers and rebind protection",
            ));
        }
        if config.query_timeout_ms == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DNS query timeout must be positive",
            ));
        }
        let update = context.updates.clone().lock_owned().await;
        let build = context.clone();
        let config = Arc::new(NormalizedDnsConfig::from_config(config));
        let updated = context
            .runtime
            .spawn(async move { build.build(config).await })
            .await
            .map_err(io::Error::other)?
            .ok_or_else(|| io::Error::other("could not initialize DNS upstreams"))?;
        Ok(PreparedResolver {
            context,
            resolver: updated,
            _update: update,
        })
    }
}

impl ResolverContext {
    async fn build(&self, config: Arc<NormalizedDnsConfig>) -> Option<Arc<DnsForwarder>> {
        DnsForwarder::build(
            config,
            self.gateway_ips.clone(),
            self.network_policy.clone(),
            self.platform_policy.clone(),
            self.shared.clone(),
            self.gateway,
        )
        .await
    }
}

/// Owns the operator-configured upstream client(s), gateway IP set,
/// network policy, and normalized DNS config. Cheaply cloneable via
/// `Arc`.
pub(crate) struct DnsForwarder {
    /// Resolver used when the guest queries the gateway IP. Explicitly configured nameservers use
    /// direct clients; on Windows, host-default queries use the system DNS Client so interface,
    /// VPN, NRPT and resolver-health policy remains owned by the operating system.
    configured: ConfiguredResolver,
    /// Set of gateway IPs (v4 + v6). Queries to these IPs go through
    /// the configured upstream; queries to other IPs go through the
    /// direct path subject to network egress policy.
    gateway_ips: Arc<HashSet<IpAddr>>,
    /// Live view of the network policy. Every query loads one snapshot and
    /// uses it for all of its decisions — the block list, the `@target`
    /// resolver, and rebind protection — so a policy update applies from the
    /// next query onward without splitting a single query's verdict.
    network_policy: NetworkPolicyHandle,
    /// Optional host-owned policy floor. Direct resolvers and private DNS
    /// answers must pass this policy in addition to the tenant policy.
    platform_policy: Option<Arc<NetworkPolicy>>,
    /// Cross-thread network state. Used both for policy evaluation on
    /// the direct-upstream path (Domain rules may match the resolver IP
    /// if the guest resolved it) and for caching the resolved addresses
    /// from upstream answers so Domain rules can match on subsequent
    /// guest connects.
    shared: Arc<SharedState>,
    /// Gateway IPs returned as A / AAAA answers when the guest asks for
    /// `host.microsandbox.internal`.
    gateway: GatewayIps,
    config: Arc<NormalizedDnsConfig>,
}

/// Whether a lookup is answering the guest or refreshing a reconnect's DNS.
#[derive(Clone, Copy)]
enum DnsQueryPurpose {
    GuestLookup,
    Revalidation,
}

/// One configured upstream and its per-transport clients.
struct ConfiguredUpstream {
    /// SocketAddr of this upstream — needed to build `tcp` on demand
    /// and for diagnostic logging.
    addr: SocketAddr,
    /// UDP client, connected at startup. Cheap to build for every
    /// upstream: since hickory 0.26 the constructor only wraps a
    /// request sender, so socket errors surface per-query instead.
    udp: Client,
    /// Lazy TCP client. Built on first TCP query that reaches this
    /// upstream; many sandboxes never use TCP DNS at all, so we don't
    /// pay the handshake cost up front.
    tcp: OnceCell<Client>,
}

/// Backend for queries addressed to the sandbox gateway.
enum ConfiguredResolver {
    /// Direct upstreams, tried in order. Explicit nameservers always use this variant.
    Direct(Vec<ConfiguredUpstream>),
    /// The latest host-discovered upstreams. Each query holds its own snapshot.
    #[cfg(target_os = "macos")]
    Host(watch::Receiver<Arc<[ConfiguredUpstream]>>),
    #[cfg(target_os = "linux")]
    LinuxHost(LinuxHostResolver),
    /// Native Windows DNS Client used only when no nameserver was explicitly configured.
    #[cfg(windows)]
    WindowsSystem(WindowsSystemResolver),
}

/// Outcome of upstream selection. The query may be forwarded through
/// the configured upstreams or one guest-chosen resolver, synthesized
/// as NXDOMAIN (policy denied the resolver IP), or synthesized as
/// SERVFAIL (couldn't reach upstream).
enum UpstreamChoice {
    /// Walk the configured upstreams in order, falling over on timeout
    /// or transport failure.
    Configured,
    /// Forward to the single resolver the guest aimed at. Not subject
    /// to failover: substituting a different server would silently
    /// redirect a query the guest addressed deliberately.
    Direct(Client),
    PolicyDenied,
    ServFail,
}

/// Pure routing decision: where should this query go, given the guest's
/// chosen target and the policy. Extracted from [`DnsForwarder`] so the
/// rule logic is testable without spinning up a real upstream client.
#[derive(Debug, PartialEq, Eq)]
enum UpstreamDecision {
    /// Use the operator-configured upstream.
    Configured,
    /// Forward directly to this resolver IP over the matching transport.
    Direct(SocketAddr),
    /// Network policy denied egress to the chosen resolver — synthesize
    /// an NXDOMAIN denial.
    PolicyDenied,
}

impl DnsForwarder {
    /// Atomically snapshot the current DNS forwarder and matching network policy
    /// under the enforcement read lock so a combined DNS + policy update never
    /// pairs a new resolver with an old policy (or vice versa).
    pub(crate) fn snapshot(handle: &DnsForwarderHandle) -> Option<(Arc<Self>, Arc<NetworkPolicy>)> {
        loop {
            let candidate = handle.borrow().clone()?;
            let policy = {
                let guard = candidate.network_policy.read_guard();
                let current = handle.borrow().clone();
                if current
                    .as_ref()
                    .is_some_and(|cur| Arc::ptr_eq(cur, &candidate))
                {
                    Arc::clone(&guard.policy)
                } else {
                    continue;
                }
            };
            return Some((candidate, policy));
        }
    }

    /// Check whether `hostname` still resolves to the IP the app wants to use.
    ///
    /// Reuse a cached answer if it has not expired. Otherwise, look up the name
    /// using the sandbox's DNS rules and resolver settings. Return `false` if
    /// the lookup fails, the answer is blocked, or it does not include `addr`.
    pub(crate) async fn revalidate_hostname(&self, hostname: &str, addr: IpAddr) -> bool {
        let addr = normalize_ip_addr(addr);
        let Ok(name) = Name::from_ascii(hostname) else {
            return false;
        };
        let family = match addr {
            IpAddr::V4(_) => ResolvedHostnameFamily::Ipv4,
            IpAddr::V6(_) => ResolvedHostnameFamily::Ipv6,
        };
        if self
            .shared
            .any_resolved_hostname(addr, |candidate| candidate == hostname)
        {
            return true;
        }

        let query = Self::build_address_query(name, family);
        let Ok(raw) = query.to_bytes() else {
            return false;
        };
        let network_policy = self.network_policy.load();
        let Some(response) = self
            .forward_query(
                &raw,
                None,
                Transport::Udp,
                None,
                DnsQueryPurpose::Revalidation,
                Arc::clone(&network_policy),
            )
            .await
        else {
            return false;
        };
        let Ok(mut response) = Message::from_bytes(&response) else {
            return false;
        };
        if response.metadata.truncation {
            let Some(bytes) = self
                .forward_query(
                    &raw,
                    None,
                    Transport::Tcp,
                    None,
                    DnsQueryPurpose::Revalidation,
                    network_policy,
                )
                .await
            else {
                return false;
            };
            let Ok(complete) = Message::from_bytes(&bytes) else {
                return false;
            };
            response = complete;
        }

        extract_addrs_and_ttl(&response, family, query.queries[0].name()).is_some_and(
            |(addresses, _)| {
                addresses
                    .into_iter()
                    .any(|ip| normalize_ip_addr(ip) == addr)
            },
        ) && self
            .shared
            .any_resolved_hostname(addr, |candidate| candidate == hostname)
    }

    /// Process a single raw DNS query: parse, apply block list, select
    /// upstream, forward, apply rebind protection, optionally truncate
    /// for UDP, and return the wire response. Returns `None` only when
    /// even synthesising a local error response fails (malformed bytes
    /// the parser couldn't recover anything from).
    /// `sni` is only consulted on the `Transport::Dot` direct path —
    /// it's threaded into the upstream TLS client as the server name
    /// for certificate verification. `None` falls back to the target
    /// IP as a string. UDP and plain TCP callers pass `None`.
    #[cfg(test)]
    pub(crate) async fn forward(
        &self,
        raw_query: &[u8],
        original_dst: Option<IpAddr>,
        transport: Transport,
        sni: Option<&str>,
    ) -> Option<Bytes> {
        let network_policy = self.network_policy.load();
        self.forward_with_policy(raw_query, original_dst, transport, sni, network_policy)
            .await
    }

    pub(crate) async fn forward_with_policy(
        &self,
        raw_query: &[u8],
        original_dst: Option<IpAddr>,
        transport: Transport,
        sni: Option<&str>,
        network_policy: Arc<NetworkPolicy>,
    ) -> Option<Bytes> {
        self.forward_query(
            raw_query,
            original_dst,
            transport,
            sni,
            DnsQueryPurpose::GuestLookup,
            network_policy,
        )
        .await
    }

    /// Resolves a proxy transport endpoint through the configured resolver.
    ///
    /// Proxy infrastructure is not guest traffic, so guest domain policy,
    /// rebind protection, active guest address families, and the guest DNS
    /// cache do not apply here.
    pub(crate) async fn resolve_proxy_domain(&self, domain: &str) -> io::Result<Vec<IpAddr>> {
        #[cfg(windows)]
        if matches!(&self.configured, ConfiguredResolver::WindowsSystem(_)) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "proxy relay domain resolution requires an explicit DNS nameserver on Windows",
            ));
        }

        let name = Name::from_ascii(domain).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid proxy-supplied DNS name: {error}"),
            )
        })?;
        let (ipv4, ipv6) = tokio::join!(
            self.resolve_proxy_domain_family(domain, name.clone(), ResolvedHostnameFamily::Ipv4),
            self.resolve_proxy_domain_family(domain, name, ResolvedHostnameFamily::Ipv6),
        );

        let mut addresses = Vec::new();
        let mut last_error = None;
        for result in [ipv4, ipv6] {
            match result {
                Ok(mut resolved) => addresses.append(&mut resolved),
                Err(error) => last_error = Some(error),
            }
        }

        if addresses.is_empty() {
            Err(last_error.unwrap_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("proxy relay domain {domain:?} has no usable address"),
                )
            }))
        } else {
            Ok(addresses)
        }
    }

    /// Resolves one address family for a proxy transport endpoint.
    async fn resolve_proxy_domain_family(
        &self,
        domain: &str,
        name: Name,
        family: ResolvedHostnameFamily,
    ) -> io::Result<Vec<IpAddr>> {
        let query = Self::build_address_query(name, family);
        let raw_query = query
            .to_bytes()
            .map_err(|error| io::Error::other(format!("failed to encode DNS query: {error}")))?;
        let response = self
            .forward_to_configured(&raw_query, &query, domain, Transport::Udp)
            .await
            .ok_or_else(|| io::Error::other("proxy relay DNS query failed"))?;

        Ok(
            extract_addrs_and_ttl(&response, family, query.queries[0].name())
                .map_or_else(Vec::new, |(addresses, _)| addresses),
        )
    }

    /// Build an address lookup. The caller chooses how to send it and which
    /// DNS rules apply; building a query does not bypass or apply any policy.
    fn build_address_query(name: Name, family: ResolvedHostnameFamily) -> Message {
        let record_type = match family {
            ResolvedHostnameFamily::Ipv4 => RecordType::A,
            ResolvedHostnameFamily::Ipv6 => RecordType::AAAA,
        };
        let mut query = Message::new(0, MessageType::Query, OpCode::Query);
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(name, record_type));

        let mut edns = Edns::new();
        edns.set_max_payload(4096);
        query.edns = Some(edns);
        query
    }

    /// Handle a DNS lookup using the sandbox's DNS rules and resolver settings.
    async fn forward_query(
        &self,
        raw_query: &[u8],
        original_dst: Option<IpAddr>,
        transport: Transport,
        sni: Option<&str>,
        purpose: DnsQueryPurpose,
        network_policy: Arc<NetworkPolicy>,
    ) -> Option<Bytes> {
        let query_msg = Message::from_bytes(raw_query).ok()?;
        let guest_id = query_msg.metadata.id;

        let question = match single_question(&query_msg) {
            Ok(question) => question,
            Err(rcode) => return build_status_response(&query_msg, rcode),
        };
        let query_type = question.query_type();
        let query_name = question.name().to_string();
        // A decoded DNS name has one wire root. Keep the original spelling
        // when passing the name to the cache so it removes that root only once.
        let domain = query_name.strip_suffix('.').unwrap_or(&query_name);

        // Refuse queries denied by the network policy. DNS is evaluated
        // as egress over the guest-facing DNS transport, so deny-by-
        // default policies fail closed unless a rule allows the name or
        // the DNS protocol/port.
        if decide_dns_action(&network_policy, domain, transport).is_deny() {
            tracing::debug!(domain = %domain, "DNS query denied by network policy");
            // NXDOMAIN, not REFUSED: stub resolvers (e.g. glibc) don't
            // fail-fast on REFUSED, so a denied lookup hangs the guest in a
            // deny-by-default sandbox. NXDOMAIN is a synthetic negative that
            // fails the lookup immediately — the convention DNS blockers
            // (Pi-hole et al.) use for filtered names.
            return build_status_response(&query_msg, ResponseCode::NXDomain);
        }

        if let Some(family) = inactive_query_family(query_type, self.gateway) {
            tracing::debug!(
                domain = %domain,
                ?family,
                "DNS query family is inactive for this sandbox",
            );
            self.shared.clear_resolved_hostname(&query_name, family);
            return build_status_response(&query_msg, ResponseCode::NoError);
        }

        // Locally synthesize answers for the host alias; MX / TXT / etc.
        // fall through to upstream.
        if domain.eq_ignore_ascii_case(crate::HOST_ALIAS)
            && let Some(response) =
                synthesize_host_alias_response(&query_msg, self.gateway, query_type)
        {
            return Some(response);
        }

        // Local-network names describe the host's network: names in the
        // multicast zones can reach multicast DNS, and reverse names of
        // private addresses map internal hosts. Rebind protection only
        // filters address records, so without this their PTR, SRV and TXT
        // answers would reach a sandbox that may not reach that network.
        let to_gateway = original_dst.is_none_or(|dst| self.gateway_ips.contains(&dst));
        if to_gateway
            && self.config.rebind_protection
            && !NamePolicy::new(
                &network_policy,
                self.platform_policy.as_deref(),
                &self.shared,
            )
            .allows_name(question.name())
        {
            tracing::debug!(domain = %domain, "local-network DNS name refused by network policy");
            return build_status_response(&query_msg, ResponseCode::NXDomain);
        }

        // Pick upstream based on where the guest aimed and the network
        // policy, then forward. On the configured path, walk the
        // upstreams in order so a timeout or transport failure falls
        // over to the next one; the guest was handed the gateway as its
        // only nameserver, so it cannot retry elsewhere itself.
        let response = match self
            .select_upstream(&network_policy, original_dst, transport, sni)
            .await
        {
            UpstreamChoice::PolicyDenied => {
                tracing::debug!(
                    domain = %domain,
                    ?original_dst,
                    "DNS resolver denied by network policy"
                );
                return build_status_response(&query_msg, ResponseCode::NXDomain);
            }
            UpstreamChoice::ServFail => None,
            UpstreamChoice::Direct(client) => self.send_query(&client, &query_msg, domain).await,
            UpstreamChoice::Configured => {
                self.forward_to_configured(raw_query, &query_msg, domain, transport)
                    .await
            }
        };
        let Some(mut response_msg) = response else {
            return build_status_response(&query_msg, ResponseCode::ServFail);
        };

        // Validate before caching: rejected aliases must never authorize a later
        // connection. All configured resolver backends converge here.
        // Cache bindings may expire or change while upstream is pending. Take
        // a fresh view for this synchronous authorization stage, including the
        // question, rather than retaining the preflight snapshot across await.
        let network_policy = self.network_policy.load();
        let name_policy = NamePolicy::new(
            &network_policy,
            self.platform_policy.as_deref(),
            &self.shared,
        );
        if self.config.rebind_protection
            && ((to_gateway && !name_policy.allows_name(question.name()))
                || !filter_response(&name_policy, &query_msg, &mut response_msg, to_gateway))
        {
            tracing::debug!(domain = %domain, "DNS response refused by network policy");
            return build_status_response(&query_msg, ResponseCode::NXDomain);
        }

        // Cache the resolved addresses so policy `Domain` /
        // `DomainSuffix` rules can later match when the guest connects
        // to one of them.
        if let Some(family) = family_for_query_type(query_type) {
            if let Some((addrs, ttl)) =
                extract_addrs_and_ttl(&response_msg, family, question.name())
            {
                if !self
                    .shared
                    .cache_resolved_hostname(&query_name, family, addrs, ttl)
                {
                    tracing::debug!(domain = %domain, "DNS binding capacity exceeded");
                    return build_status_response(&query_msg, ResponseCode::ServFail);
                }
            } else if matches!(purpose, DnsQueryPurpose::GuestLookup) {
                // Guest lookups keep their existing invalidation behavior.
                // Reconnect failures must leave other valid answers alone.
                self.shared.clear_resolved_hostname(&query_name, family);
            }
        }

        // Preserve the guest's transaction id.
        response_msg.metadata.id = guest_id;
        let response_bytes = response_msg.to_bytes().ok()?;

        // UDP truncation: if the wire response exceeds the buffer the
        // guest advertised via EDNS (default 512 if no OPT), reply with
        // a header-only response carrying TC=1 and the original
        // question; the stub retries over TCP, which we also intercept.
        if transport == Transport::Udp {
            let max_size = query_msg.max_payload() as usize;
            if response_bytes.len() > max_size {
                tracing::debug!(
                    domain = %domain,
                    response_size = response_bytes.len(),
                    advertised = max_size,
                    "DNS response exceeds guest UDP buffer; setting TC=1"
                );
                return build_truncated_response(&query_msg).map(Bytes::from);
            }
        }

        Some(Bytes::from(response_bytes))
    }

    /// Resolve a routing decision into a concrete upstream client.
    /// Per-query client build for the direct path. UDP socket bind is
    /// cheap; TCP pays a handshake. Pooling is intentionally omitted —
    /// add an LRU keyed by (ip, transport) if profiling shows it
    /// matters.
    async fn select_upstream(
        &self,
        network_policy: &NetworkPolicy,
        original_dst: Option<IpAddr>,
        transport: Transport,
        sni: Option<&str>,
    ) -> UpstreamChoice {
        match decide_upstream_with_platform(
            &self.gateway_ips,
            network_policy,
            self.platform_policy.as_deref(),
            &self.shared,
            original_dst,
            transport,
        ) {
            UpstreamDecision::Configured => UpstreamChoice::Configured,
            UpstreamDecision::PolicyDenied => UpstreamChoice::PolicyDenied,
            UpstreamDecision::Direct(addr) => {
                match build_direct_client(addr, transport, sni, self.config.query_timeout).await {
                    Some(client) => UpstreamChoice::Direct(client),
                    None => UpstreamChoice::ServFail,
                }
            }
        }
    }

    /// Forward a query to the configured upstreams, in order, stopping
    /// at the first that answers. Falls over on per-query timeout or
    /// transport failure, which is the whole point: the guest holds the
    /// gateway as its only nameserver and cannot try the rest itself.
    /// `None` when every upstream is unusable.
    async fn forward_to_configured(
        &self,
        _raw_query: &[u8],
        query_msg: &Message,
        domain: &str,
        transport: Transport,
    ) -> Option<Message> {
        match &self.configured {
            ConfiguredResolver::Direct(upstreams) => {
                self.query_upstreams(upstreams, query_msg, domain, transport)
                    .await
            }
            #[cfg(target_os = "macos")]
            ConfiguredResolver::Host(upstreams) => {
                let upstreams = Arc::clone(&upstreams.borrow());
                self.query_upstreams(&upstreams, query_msg, domain, transport)
                    .await
            }
            #[cfg(target_os = "linux")]
            ConfiguredResolver::LinuxHost(resolver) => {
                let upstreams = resolver.upstreams(self.config.query_timeout).await;
                if upstreams.is_empty() {
                    return None;
                }
                if let Some(response) = self
                    .query_upstreams(&upstreams, query_msg, domain, transport)
                    .await
                {
                    return Some(response);
                }

                let refreshed = resolver
                    .after_transport_failure(&upstreams, transport, self.config.query_timeout)
                    .await?;
                self.query_upstreams(&refreshed, query_msg, domain, transport)
                    .await
            }
            #[cfg(windows)]
            ConfiguredResolver::WindowsSystem(resolver) => {
                match resolver.query(_raw_query, transport).await {
                    Ok(response) => match Message::from_bytes(&response) {
                        Ok(mut message) => {
                            expand_names(&mut message, &response)?;
                            Some(message)
                        }
                        Err(error) => {
                            tracing::warn!(
                                domain = %domain,
                                error = %error,
                                "Windows system DNS returned an invalid response",
                            );
                            None
                        }
                    },
                    Err(error) => {
                        tracing::warn!(
                            domain = %domain,
                            error = %error,
                            "Windows system DNS query failed",
                        );
                        None
                    }
                }
            }
        }
    }

    /// Walk the configured list until an upstream returns a response.
    async fn query_upstreams(
        &self,
        upstreams: &[ConfiguredUpstream],
        query_msg: &Message,
        domain: &str,
        transport: Transport,
    ) -> Option<Message> {
        for (index, upstream) in upstreams.iter().enumerate() {
            let Some(client) = self.client_for(upstream, transport).await else {
                continue;
            };
            if let Some(response) = self.send_query(&client, query_msg, domain).await {
                return Some(response);
            }
            if index + 1 < upstreams.len() {
                tracing::debug!(
                    domain = %domain,
                    upstream = %upstream.addr,
                    "upstream DNS unusable, trying next configured nameserver",
                );
            }
        }
        None
    }

    /// Send one query to one upstream. `None` means this upstream did
    /// not produce a usable answer, which is what makes the caller fall
    /// over to the next one: a per-query timeout and a transport error
    /// both arrive as `Some(Err)`, and a closed stream as `None`.
    ///
    /// A response that *arrives* is returned as-is even when it carries
    /// SERVFAIL or REFUSED. That is an answer from a working resolver,
    /// not an unusable server, and re-asking the next one would change
    /// what the sandbox resolves rather than just repairing reachability.
    async fn send_query(
        &self,
        client: &Client,
        query_msg: &Message,
        domain: &str,
    ) -> Option<Message> {
        let mut send = client.send(DnsRequest::from(query_msg.clone()));
        match send.next().await {
            Some(Ok(resp)) => {
                let (mut message, wire) = resp.into_parts();
                expand_names(&mut message, &wire)?;
                Some(message)
            }
            Some(Err(e)) => {
                tracing::warn!(domain = %domain, error = %e, "upstream DNS send failed");
                None
            }
            None => {
                tracing::warn!(domain = %domain, "upstream DNS closed stream without a response");
                None
            }
        }
    }

    /// Get the client for one configured upstream on `transport`. UDP
    /// is shared (pre-connected at startup); TCP is built on first use
    /// and cached per upstream. DoT guests reuse the TCP client — the
    /// configured upstream is typically on the host's loopback or
    /// internal network and serves plain DNS, so re-TLSing there is
    /// overkill.
    ///
    /// Called per upstream as the query walks the list, so an upstream
    /// that is never reached never pays for a TCP handshake.
    async fn client_for(
        &self,
        upstream: &ConfiguredUpstream,
        transport: Transport,
    ) -> Option<Client> {
        match transport {
            Transport::Udp => Some(upstream.udp.clone()),
            Transport::Tcp | Transport::Dot => {
                let timeout = self.config.query_timeout;
                let addr = upstream.addr;
                upstream
                    .tcp
                    .get_or_try_init(
                        || async move { build_tcp_client(addr, timeout).await.ok_or(()) },
                    )
                    .await
                    .ok()
                    .cloned()
            }
        }
    }

    /// Spawn the forwarder init task on the given tokio runtime.
    /// Connects to the configured upstream asynchronously and publishes
    /// the resulting [`DnsForwarder`] on the returned
    /// [`DnsForwarderHandle`].
    ///
    /// Both the UDP proxy ([`super::proxies::udp::UdpProxy`]) and the
    /// TCP/53 proxy ([`super::proxies::tcp::TcpProxy`]) clone the
    /// handle and [`Self::wait`] before serving any query, so they
    /// share one configured upstream + policy across transports.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn spawn(
        handle: &tokio::runtime::Handle,
        updates: DnsConfigHandle,
        config: Arc<NormalizedDnsConfig>,
        gateway_ips: Arc<HashSet<IpAddr>>,
        network_policy: NetworkPolicyHandle,
        platform_policy: Option<Arc<NetworkPolicy>>,
        shared: Arc<SharedState>,
        gateway: GatewayIps,
    ) -> DnsForwarderHandle {
        let (forwarder_tx, forwarder_rx) = watch::channel(None);
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        let boot = lock
            .clone()
            .try_lock_owned()
            .expect("fresh DNS initialization lock");
        let context = Arc::new(ResolverContext {
            sender: forwarder_tx,
            runtime: handle.clone(),
            updates: lock,
            gateway_ips,
            network_policy,
            platform_policy,
            shared,
            gateway,
            boot_nameservers: config.nameservers.clone(),
        });
        assert!(
            updates.active.set(context.clone()).is_ok(),
            "DNS resolver already started"
        );
        handle.spawn(async move {
            let _boot = boot;
            context.sender.send_replace(context.build(config).await);
        });
        forwarder_rx
    }

    /// Build the forwarder. An invalid explicit resolver configuration fails
    /// initialization. Host-discovered resolvers can become available later.
    async fn build(
        config: Arc<NormalizedDnsConfig>,
        gateway_ips: Arc<HashSet<IpAddr>>,
        network_policy: NetworkPolicyHandle,
        platform_policy: Option<Arc<NetworkPolicy>>,
        shared: Arc<SharedState>,
        gateway: GatewayIps,
    ) -> Option<Arc<Self>> {
        let configured = if !config.nameservers.is_empty() {
            match resolve_nameservers(&config.nameservers).await {
                Ok(upstreams) if !upstreams.is_empty() => ConfiguredResolver::Direct(
                    Self::build_direct_upstreams(upstreams, config.query_timeout).await?,
                ),
                Ok(_) => {
                    tracing::error!("no configured nameservers resolved to an address");
                    return None;
                }
                Err(e) => {
                    tracing::error!(error = %e, "failed to resolve configured nameservers");
                    return None;
                }
            }
        } else {
            #[cfg(windows)]
            {
                ConfiguredResolver::WindowsSystem(WindowsSystemResolver::new(config.query_timeout))
            }
            #[cfg(target_os = "macos")]
            {
                ConfiguredResolver::Host(Self::watch_host_upstreams(config.query_timeout).await)
            }
            #[cfg(target_os = "linux")]
            {
                ConfiguredResolver::LinuxHost(LinuxHostResolver::new())
            }
            #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
            match read_host_dns_config().await {
                Ok(host) if !host.addresses.is_empty() => ConfiguredResolver::Direct(
                    Self::build_direct_upstreams(host.addresses, config.query_timeout).await?,
                ),
                Ok(_) => {
                    tracing::error!("no upstream DNS servers discovered from host");
                    return None;
                }
                Err(e) => {
                    tracing::error!(error = %e, "failed to read host DNS configuration");
                    return None;
                }
            }
        };

        Some(Arc::new(Self {
            configured,
            gateway_ips,
            network_policy,
            platform_policy,
            shared,
            gateway,
            config,
        }))
    }

    /// Subscribe before the first read so a change during startup is queued for a second read.
    #[cfg(target_os = "macos")]
    async fn watch_host_upstreams(
        query_timeout: Duration,
    ) -> watch::Receiver<Arc<[ConfiguredUpstream]>> {
        let mut watcher = HostDnsWatch::new().inspect_err(|error| {
            tracing::warn!(%error, "host DNS notifications unavailable; retrying in background");
        }).ok();
        let (initial, mut recheck_interval) = match Self::read_host_config().await {
            Ok(host) => (
                Self::build_host_upstreams(host.addresses, query_timeout).await,
                host.file_backed.then_some(HOST_DNS_FILE_RECHECK_INTERVAL),
            ),
            Err(_) => (Arc::default(), Some(HOST_DNS_RETRY_INTERVAL)),
        };
        let (updates, upstreams) = watch::channel(initial);

        tokio::spawn(async move {
            loop {
                let delay = if watcher.is_none() {
                    Some(HOST_DNS_RETRY_INTERVAL)
                } else {
                    recheck_interval
                };
                let changed = tokio::select! {
                    _ = updates.closed() => break,
                    result = async { watcher.as_mut().expect("watcher available").changed().await }, if watcher.is_some() => {
                        match result {
                            Ok(()) => true,
                            Err(error) => {
                                tracing::warn!(%error, "host DNS watcher stopped; retrying in background");
                                watcher = None;
                                false
                            }
                        }
                    }
                    _ = tokio::time::sleep(delay.unwrap_or_default()), if delay.is_some() => {
                        if watcher.is_none() {
                            watcher = HostDnsWatch::new().ok();
                        }
                        false
                    }
                };

                match Self::read_host_config().await {
                    Ok(next) => {
                        recheck_interval =
                            next.file_backed.then_some(HOST_DNS_FILE_RECHECK_INTERVAL);
                        let different = !updates
                            .borrow()
                            .iter()
                            .map(|upstream| upstream.addr)
                            .eq(next.addresses.iter().copied());
                        if changed || different {
                            // A network change can invalidate an open TCP connection even when
                            // the new network uses the same resolver address.
                            let upstreams =
                                Self::build_host_upstreams(next.addresses, query_timeout).await;
                            tracing::debug!(
                                count = upstreams.len(),
                                "refreshed host DNS upstreams"
                            );
                            updates.send_replace(upstreams);
                        }
                    }
                    Err(_) => recheck_interval = Some(HOST_DNS_RETRY_INTERVAL),
                }
            }
        });

        upstreams
    }

    #[cfg(target_os = "macos")]
    async fn read_host_config() -> io::Result<HostDnsConfig> {
        match read_host_dns_config().await {
            Ok(host) => Ok(host),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(HostDnsConfig {
                addresses: Vec::new(),
                file_backed: true,
            }),
            Err(error) => {
                tracing::debug!(%error, "could not read host DNS configuration");
                Err(error)
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    async fn build_host_upstreams(
        addresses: Vec<SocketAddr>,
        query_timeout: Duration,
    ) -> Arc<[ConfiguredUpstream]> {
        if addresses.is_empty() {
            return Arc::default();
        }
        Self::build_direct_upstreams(addresses, query_timeout)
            .await
            .unwrap_or_default()
            .into()
    }

    /// Build every direct upstream so the gateway path can fall over when one is unreachable.
    async fn build_direct_upstreams(
        upstreams: Vec<SocketAddr>,
        query_timeout: Duration,
    ) -> Option<Vec<ConfiguredUpstream>> {
        let mut configured = Vec::with_capacity(upstreams.len());
        for addr in upstreams {
            let Some(udp) = build_udp_client(addr, query_timeout).await else {
                tracing::warn!(upstream = %addr, "skipping upstream: failed to build UDP client");
                continue;
            };
            configured.push(ConfiguredUpstream {
                addr,
                udp,
                tcp: OnceCell::new(),
            });
        }
        if configured.is_empty() {
            tracing::error!("no upstream DNS client could be built");
            return None;
        }
        Some(configured)
    }

    /// Read the current resolver, waiting for initialization if it is still in progress.
    /// A failed initialization publishes `None`; a later update can recover it.
    pub(crate) async fn wait(mut handle: DnsForwarderHandle) -> Option<Arc<Self>> {
        if let Some(f) = handle.borrow().clone() {
            return Some(f);
        }
        handle.changed().await.ok()?;
        handle.borrow().clone()
    }

    /// Build a forwarder for proxy tests, optionally over a test upstream.
    #[cfg(test)]
    pub(crate) async fn for_proxy_test(
        shared: Arc<SharedState>,
        gateway: GatewayIps,
        upstream: Option<SocketAddr>,
    ) -> Arc<Self> {
        let config = Arc::new(NormalizedDnsConfig::from_config(
            crate::config::DnsConfig::default(),
        ));
        let upstream = upstream.unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 9)));
        let udp = build_udp_client(upstream, config.query_timeout)
            .await
            .expect("test UDP client should initialize");
        let gateway_ips = Arc::new(
            gateway
                .ipv4
                .map(IpAddr::V4)
                .into_iter()
                .chain(gateway.ipv6.map(IpAddr::V6))
                .collect(),
        );

        Arc::new(Self {
            configured: ConfiguredResolver::Direct(vec![ConfiguredUpstream {
                addr: upstream,
                udp,
                tcp: OnceCell::new(),
            }]),
            gateway_ips,
            network_policy: NetworkPolicyHandle::new(NetworkPolicy::allow_all()),
            platform_policy: None,
            shared,
            gateway,
            config,
        })
    }
}

/// Return whether a private/reserved DNS answer was explicitly made reachable.
///
/// Rebind protection remains fail-closed unless an address-only TCP or UDP
/// policy evaluation allows the answer. Port-scoped rules do not qualify here;
/// they cannot be evaluated safely before the guest chooses a connection port.
#[cfg(test)]
fn policy_allows_rebind_address(
    policy: &NetworkPolicy,
    shared: &SharedState,
    addr: IpAddr,
) -> bool {
    policies_allow_rebind_address(policy, None, shared, addr)
}

/// Return whether both the platform floor and tenant policy admit a private answer.
#[cfg(test)]
fn policies_allow_rebind_address(
    policy: &NetworkPolicy,
    platform_policy: Option<&NetworkPolicy>,
    shared: &SharedState,
    addr: IpAddr,
) -> bool {
    [crate::policy::Protocol::Tcp, crate::policy::Protocol::Udp]
        .into_iter()
        .any(|protocol| {
            let platform_allows = platform_policy.is_none_or(|platform| {
                platform
                    .evaluate_egress_ip(addr, protocol, shared)
                    .is_allow()
            });
            platform_allows
                && policy.evaluate_explicit_egress_ip(addr, protocol, shared) == Some(Action::Allow)
        })
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Decide where a query goes based on the guest-chosen `original_dst`,
/// the gateway IP set, and the network policy. Pure function — no
/// upstream connection happens here. Lifted out of [`DnsForwarder`] so
/// the rule logic is testable without a real upstream client.
#[cfg(test)]
fn decide_upstream(
    gateway_ips: &HashSet<IpAddr>,
    policy: &NetworkPolicy,
    shared: &SharedState,
    original_dst: Option<IpAddr>,
    transport: Transport,
) -> UpstreamDecision {
    decide_upstream_with_platform(gateway_ips, policy, None, shared, original_dst, transport)
}

fn decide_upstream_with_platform(
    gateway_ips: &HashSet<IpAddr>,
    policy: &NetworkPolicy,
    platform_policy: Option<&NetworkPolicy>,
    shared: &SharedState,
    original_dst: Option<IpAddr>,
    transport: Transport,
) -> UpstreamDecision {
    // No `original_dst` recorded — fall back to the configured upstream
    // (safe default; happens only if smoltcp didn't populate metadata).
    let Some(dst) = original_dst else {
        return UpstreamDecision::Configured;
    };
    if gateway_ips.contains(&dst) {
        return UpstreamDecision::Configured;
    }
    // Direct path: the guest aimed at a non-gateway resolver. Consult
    // the egress policy for that resolver IP over the transport's
    // corresponding port and protocol.
    let policy_dst = SocketAddr::new(dst, transport.upstream_port());
    if platform_policy.is_some_and(|platform| {
        platform
            .evaluate_egress(policy_dst, transport.policy_protocol(), shared)
            .is_deny()
    }) || policy
        .evaluate_egress(policy_dst, transport.policy_protocol(), shared)
        .is_deny()
    {
        return UpstreamDecision::PolicyDenied;
    }
    UpstreamDecision::Direct(policy_dst)
}

/// Evaluate a guest-issued DNS query against the network policy. Pure
/// function — no I/O — so the denial logic is testable without a real
/// upstream client. Names that don't parse as a [`DomainName`] take the
/// nameless path, where only `Any` rules can match.
fn decide_dns_action(policy: &NetworkPolicy, domain: &str, transport: Transport) -> Action {
    match domain.parse::<DomainName>() {
        Ok(canonical) => policy.evaluate_dns_query(
            &canonical,
            transport.policy_protocol(),
            transport.upstream_port(),
        ),
        Err(_) => policy.evaluate_dns_query_without_name(
            transport.policy_protocol(),
            transport.upstream_port(),
        ),
    }
}

/// Build a status-only response (no answers, no authority) with the given
/// RCODE. Used for locally-synthesized NXDOMAIN (block list / policy deny /
/// rebind rejection) and SERVFAIL (upstream unreachable). The guest's
/// transaction id, OPCODE and RD bit are echoed.
fn build_status_response(query: &Message, rcode: ResponseCode) -> Option<Bytes> {
    let mut response = Message::response(query.metadata.id, query.metadata.op_code);
    response.metadata.recursion_desired = query.metadata.recursion_desired;
    response.metadata.response_code = rcode;
    response.metadata.recursion_available = true;
    if let Some(q) = query.queries.first() {
        response.add_query(q.clone());
    }
    response.to_bytes().ok().map(Bytes::from)
}

/// Return the single DNS question this forwarder is willing to policy-check.
fn single_question(query: &Message) -> Result<&Query, ResponseCode> {
    if query.queries.len() == 1 {
        return Ok(&query.queries[0]);
    }

    Err(ResponseCode::FormErr)
}

/// Map a DNS query type to a [`ResolvedHostnameFamily`] for policy caching.
fn family_for_query_type(query_type: RecordType) -> Option<ResolvedHostnameFamily> {
    match query_type {
        RecordType::A => Some(ResolvedHostnameFamily::Ipv4),
        RecordType::AAAA => Some(ResolvedHostnameFamily::Ipv6),
        _ => None,
    }
}

/// Return the queried address family when the sandbox has no gateway for it.
fn inactive_query_family(
    query_type: RecordType,
    gateway: GatewayIps,
) -> Option<ResolvedHostnameFamily> {
    match query_type {
        RecordType::A if gateway.ipv4.is_none() => Some(ResolvedHostnameFamily::Ipv4),
        RecordType::AAAA if gateway.ipv6.is_none() => Some(ResolvedHostnameFamily::Ipv6),
        _ => None,
    }
}

/// Extract resolved IP addresses and the minimum TTL across answers of
/// the requested family. Zero-TTL answers are floored to
/// [`RESOLVED_HOSTNAME_MIN_TTL_SECS`] so an immediate connect following
/// a successful lookup does not fail closed.
fn extract_addrs_and_ttl(
    response: &Message,
    family: ResolvedHostnameFamily,
    query_name: &Name,
) -> Option<(Vec<IpAddr>, Duration)> {
    if response.metadata.response_code != ResponseCode::NoError {
        return None;
    }

    let mut eligible_names = HashSet::from([dns_owner_key(query_name)]);
    let mut ttl: Option<Duration> = None;

    // CNAME answers are allowed only when they start from the queried owner.
    // Iterate to support ordinary alias chains without trusting unrelated RRs.
    let mut changed = true;
    while changed {
        changed = false;
        for record in &response.answers {
            let owner = dns_owner_key(&record.name);
            if !eligible_names.contains(&owner) {
                continue;
            }

            if let RData::CNAME(CNAME(canonical)) = &record.data {
                let record_ttl = dns_record_ttl(record.ttl);
                ttl = Some(ttl.map_or(record_ttl, |current| current.min(record_ttl)));
                changed |= eligible_names.insert(dns_owner_key(canonical));
            }
        }
    }

    let mut addrs = Vec::new();

    for record in &response.answers {
        if !eligible_names.contains(&dns_owner_key(&record.name)) {
            continue;
        }

        let addr = match (family, &record.data) {
            (ResolvedHostnameFamily::Ipv4, RData::A(a)) => IpAddr::V4((*a).into()),
            (ResolvedHostnameFamily::Ipv6, RData::AAAA(aaaa)) => IpAddr::V6((*aaaa).into()),
            _ => continue,
        };
        addrs.push(addr);
        let record_ttl = dns_record_ttl(record.ttl);
        ttl = Some(ttl.map_or(record_ttl, |current| current.min(record_ttl)));
    }

    if addrs.is_empty() {
        None
    } else {
        ttl.map(|ttl| (addrs, ttl))
    }
}

fn dns_owner_key(name: &Name) -> Name {
    // Name equality is case-insensitive but includes the root flag. Match
    // owner labels directly so literal periods in a label keep their identity.
    let mut name = name.clone();
    name.set_fqdn(true);
    name
}

fn dns_record_ttl(ttl: u32) -> Duration {
    Duration::from_secs(u64::from(ttl.max(RESOLVED_HOSTNAME_MIN_TTL_SECS)))
}

/// Synthesize an A/AAAA response for `host.microsandbox.internal`. Returns
/// `None` for non-A/AAAA queries so the caller keeps forwarding upstream.
fn synthesize_host_alias_response(
    query: &Message,
    gateway: GatewayIps,
    qtype: RecordType,
) -> Option<Bytes> {
    let question = query.queries.first()?;
    let name = question.name().clone();

    let rdata = match qtype {
        RecordType::A => RData::A(A::from(gateway.ipv4?)),
        RecordType::AAAA => RData::AAAA(AAAA::from(gateway.ipv6?)),
        _ => return None,
    };

    let mut response = Message::response(query.metadata.id, query.metadata.op_code);
    response.metadata.recursion_desired = query.metadata.recursion_desired;
    response.metadata.response_code = ResponseCode::NoError;
    response.metadata.recursion_available = true;
    response.metadata.authoritative = true;
    response.add_query(question.clone());
    response.add_answer(Record::from_rdata(name, HOST_ALIAS_TTL_SECS, rdata));

    response.to_bytes().ok().map(Bytes::from)
}

/// Build a header-only NoError response with TC=1. RFC 5966 §3 requires
/// servers to set TC when truncating; the guest's stub then retries the
/// query over TCP per RFC 7766.
fn build_truncated_response(query: &Message) -> Option<Vec<u8>> {
    let mut response = Message::response(query.metadata.id, query.metadata.op_code);
    response.metadata.recursion_desired = query.metadata.recursion_desired;
    response.metadata.response_code = ResponseCode::NoError;
    response.metadata.recursion_available = true;
    response.metadata.truncation = true;
    if let Some(q) = query.queries.first() {
        response.add_query(q.clone());
    }
    response.to_bytes().ok()
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    mod security_tests;

    use super::*;
    use crate::policy::{Action, Destination, NetworkProfile, Protocol, Rule};
    use hickory_net::proto::op::{Edns, MessageType, OpCode, Query};
    use hickory_net::proto::rr::{DNSClass, Name, RecordType};
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn make_query(name: &str, qtype: RecordType) -> Message {
        let mut msg = Message::new(0x4242, MessageType::Query, OpCode::Query);
        msg.metadata.recursion_desired = true;
        let parsed = Name::from_ascii(name).expect("valid dns name");
        let mut q = Query::new();
        q.set_name(parsed);
        q.set_query_type(qtype);
        q.set_query_class(DNSClass::IN);
        msg.add_query(q);
        msg
    }

    /// Black-hole UDP server: recv the query, never send a reply, so the
    /// client hits its per-query timeout. Mirrors `dns::client::tests`.
    async fn blackhole_udp() -> SocketAddr {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let _ = sock.recv_from(&mut buf).await;
            }
        });
        addr
    }

    /// UDP server that answers every query with `answer_ip`, and reports
    /// how many queries it received so a test can prove an upstream was
    /// never consulted.
    async fn responding_udp(answer_ip: Ipv4Addr) -> (SocketAddr, Arc<AtomicUsize>) {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&hits);
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let Ok((len, from)) = sock.recv_from(&mut buf).await else {
                    continue;
                };
                seen.fetch_add(1, Ordering::SeqCst);
                let Ok(query) = Message::from_bytes(&buf[..len]) else {
                    continue;
                };
                let mut resp =
                    Message::new(query.metadata.id, MessageType::Response, OpCode::Query);
                resp.metadata.recursion_desired = query.metadata.recursion_desired;
                resp.metadata.recursion_available = true;
                if let Some(q) = query.queries.first() {
                    resp.add_query(q.clone());
                    resp.answers.push(Record::from_rdata(
                        q.name().clone(),
                        60,
                        RData::A(A::from(answer_ip)),
                    ));
                }
                if let Ok(bytes) = resp.to_bytes() {
                    let _ = sock.send_to(&bytes, from).await;
                }
            }
        });
        (addr, hits)
    }

    /// Build a forwarder over `upstreams` with a short query timeout, as
    /// the gateway path uses it. No microVM or host resolver involved.
    async fn forwarder_over(upstreams: &[SocketAddr]) -> Arc<DnsForwarder> {
        let config = Arc::new(NormalizedDnsConfig {
            rebind_protection: false,
            nameservers: Vec::new(),
            query_timeout: Duration::from_millis(300),
        });
        let mut configured = Vec::new();
        for addr in upstreams {
            configured.push(ConfiguredUpstream {
                addr: *addr,
                udp: build_udp_client(*addr, config.query_timeout)
                    .await
                    .expect("udp client"),
                tcp: OnceCell::new(),
            });
        }
        let gateway_ip: IpAddr = "10.0.0.1".parse().unwrap();
        Arc::new(DnsForwarder {
            configured: ConfiguredResolver::Direct(configured),
            gateway_ips: Arc::new(HashSet::from([gateway_ip])),
            network_policy: NetworkPolicyHandle::new(NetworkPolicy::from_profiles([
                NetworkProfile::Public,
            ])),
            platform_policy: None,
            shared: Arc::new(SharedState::new(4)),
            gateway: GatewayIps {
                ipv4: Some("10.0.0.1".parse().unwrap()),
                ipv6: None,
            },
            config,
        })
    }

    /// Resolve `example.com` through the gateway path and return the
    /// first A answer, or `None` if the forwarder synthesized a failure.
    async fn resolve_via_gateway(forwarder: &DnsForwarder) -> Option<Ipv4Addr> {
        let query = make_query("example.com.", RecordType::A);
        let raw = query.to_bytes().expect("encode query");
        let gateway: IpAddr = "10.0.0.1".parse().unwrap();
        let bytes = forwarder
            .forward(&raw, Some(gateway), Transport::Udp, None)
            .await?;
        let msg = Message::from_bytes(&bytes).expect("parse response");
        if msg.metadata.response_code != ResponseCode::NoError {
            return None;
        }
        msg.answers.iter().find_map(|r| match &r.data {
            RData::A(a) => Some(Ipv4Addr::from(*a)),
            _ => None,
        })
    }

    fn response_code(bytes: &Bytes) -> ResponseCode {
        Message::from_bytes(bytes)
            .expect("parse response")
            .metadata
            .response_code
    }

    async fn resolve_name_via_gateway(forwarder: &DnsForwarder, name: &str) -> ResponseCode {
        let raw = make_query(name, RecordType::PTR)
            .to_bytes()
            .expect("encode query");
        let gateway: IpAddr = "10.0.0.1".parse().unwrap();
        let bytes = forwarder
            .forward(&raw, Some(gateway), Transport::Udp, None)
            .await
            .expect("a response");
        response_code(&bytes)
    }

    fn with_rebind_protection(forwarder: &mut Arc<DnsForwarder>) -> &mut DnsForwarder {
        let forwarder_mut = Arc::get_mut(forwarder).expect("unique test forwarder");
        forwarder_mut.config = Arc::new(NormalizedDnsConfig {
            rebind_protection: true,
            nameservers: Vec::new(),
            query_timeout: Duration::from_millis(300),
        });
        forwarder_mut
    }

    fn egress_rule(cidr: &str, action: Action) -> Rule {
        Rule {
            direction: crate::policy::Direction::Egress,
            destination: Destination::Cidr(cidr.parse().unwrap()),
            protocols: Vec::new(),
            ports: Vec::new(),
            action,
        }
    }

    /// A sandbox limited to public egress must not learn about the host's
    /// local network through multicast DNS or private reverse lookups.
    #[tokio::test]
    async fn local_network_names_are_refused_without_local_network_access() {
        let (upstream, hits) = responding_udp(Ipv4Addr::new(192, 0, 2, 7)).await;
        let mut forwarder = forwarder_over(&[upstream]).await;
        with_rebind_protection(&mut forwarder);

        for name in [
            "_services._dns-sd._udp.local.",
            "Printer.LOCAL.",
            "1.0.254.169.in-addr.arpa.",
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa.",
            "4.3.2.10.in-addr.arpa.",
            "10.in-addr.arpa.",
            "1.0.16.172.in-addr.arpa.",
            "1.0.168.192.in-addr.arpa.",
            "10.50.168.192.IN-ADDR.ARPA.",
            "1.2.64.100.in-addr.arpa.",
            "1.0.0.0.d.f.ip6.arpa.",
            "db._dns-sd._udp.0.0.254.169.in-addr.arpa.",
            "x.1.0.254.169.in-addr.arpa.",
            "_services._dns-sd._udp.8.e.f.ip6.arpa.",
            "b._dns-sd._udp.0.1.168.192.in-addr.arpa.",
        ] {
            assert_eq!(
                resolve_name_via_gateway(&forwarder, name).await,
                ResponseCode::NXDomain,
                "{name}"
            );
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "no query reaches the upstream"
        );

        for name in [
            "local.example.com.",
            "8.8.8.8.in-addr.arpa.",
            "1.1.1.172.in-addr.arpa.",
            "1.0.0.2.ip6.arpa.",
        ] {
            resolve_name_via_gateway(&forwarder, name).await;
        }
        assert_eq!(hits.load(Ordering::SeqCst), 4, "other names still resolve");
    }

    /// Only a whole local range opens the gate: a rule for one subnet or
    /// host must not expose the rest of the host's network.
    #[tokio::test]
    async fn narrow_local_rules_do_not_open_the_local_network_gate() {
        let (upstream, hits) = responding_udp(Ipv4Addr::new(192, 168, 0, 20)).await;
        for cidr in ["192.168.0.1/32", "192.168.0.0/24", "10.0.0.0/16"] {
            let mut forwarder = forwarder_over(&[upstream]).await;
            let mut policy = NetworkPolicy::from_profiles([NetworkProfile::Public]);
            policy.rules.push(egress_rule(cidr, Action::Allow));
            with_rebind_protection(&mut forwarder).network_policy =
                NetworkPolicyHandle::new(policy);
            assert_eq!(
                resolve_name_via_gateway(&forwarder, "_services._dns-sd._udp.local.").await,
                ResponseCode::NXDomain,
                "{cidr}"
            );
        }
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    /// Reverse lookups are allowed exactly where the forward answer would
    /// be: an allowed corporate range does not open a denied home LAN.
    #[tokio::test]
    async fn reverse_names_follow_the_addresses_they_name() {
        let (upstream, hits) = responding_udp(Ipv4Addr::new(192, 0, 2, 7)).await;
        let mut forwarder = forwarder_over(&[upstream]).await;
        let mut policy = NetworkPolicy::from_profiles([NetworkProfile::Public]);
        policy
            .rules
            .push(egress_rule("192.168.0.0/16", Action::Deny));
        policy.rules.push(egress_rule("10.0.0.0/8", Action::Allow));
        with_rebind_protection(&mut forwarder).network_policy = NetworkPolicyHandle::new(policy);

        assert_eq!(
            resolve_name_via_gateway(&forwarder, "5.1.168.192.in-addr.arpa.").await,
            ResponseCode::NXDomain
        );
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        assert_eq!(
            resolve_name_via_gateway(&forwarder, "5.1.0.10.in-addr.arpa.").await,
            ResponseCode::NoError
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn local_network_names_resolve_with_local_network_access() {
        let (upstream, hits) = responding_udp(Ipv4Addr::new(192, 168, 1, 20)).await;
        let mut forwarder = forwarder_over(&[upstream]).await;
        with_rebind_protection(&mut forwarder).network_policy =
            NetworkPolicyHandle::new(NetworkPolicy::from_profiles([
                NetworkProfile::Public,
                NetworkProfile::Private,
            ]));

        for name in ["printer.local.", "10.50.168.192.in-addr.arpa."] {
            assert_eq!(
                resolve_name_via_gateway(&forwarder, name).await,
                ResponseCode::NoError,
                "{name}"
            );
        }
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    /// Disabling rebind protection also opts out of the local-network check.
    #[tokio::test]
    async fn local_network_names_resolve_without_rebind_protection() {
        let (upstream, hits) = responding_udp(Ipv4Addr::new(192, 168, 1, 20)).await;
        let forwarder = forwarder_over(&[upstream]).await;

        for name in ["printer.local.", "10.50.168.192.in-addr.arpa."] {
            assert_eq!(
                resolve_name_via_gateway(&forwarder, name).await,
                ResponseCode::NoError,
                "{name}"
            );
        }
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn replacing_resolver_switches_new_queries() {
        let first_ip = Ipv4Addr::new(1, 1, 1, 1);
        let second_ip = Ipv4Addr::new(8, 8, 8, 8);
        let (first, _) = responding_udp(first_ip).await;
        let (second, _) = responding_udp(second_ip).await;
        let updates = DnsConfigHandle::default();
        let config = |addr: SocketAddr| crate::config::DnsConfig {
            nameservers: vec![addr.to_string().parse().unwrap()],
            ..Default::default()
        };
        let gateway = Ipv4Addr::new(10, 0, 0, 1);
        let receiver = DnsForwarder::spawn(
            &tokio::runtime::Handle::current(),
            updates.clone(),
            Arc::new(NormalizedDnsConfig::from_config(config(first))),
            Arc::new(HashSet::from([IpAddr::V4(gateway)])),
            NetworkPolicyHandle::new(NetworkPolicy::allow_all()),
            None,
            Arc::new(SharedState::new(4)),
            GatewayIps {
                ipv4: Some(gateway),
                ipv6: None,
            },
        );
        let initial = DnsForwarder::wait(receiver.clone()).await.unwrap();
        assert_eq!(resolve_via_gateway(&initial).await, Some(first_ip));
        // The control caller may exit immediately after the acknowledgement.
        // The network runtime must still own all upstream client tasks.
        tokio::task::spawn_blocking(move || {
            let caller = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            caller.block_on(updates.replace(config(second))).unwrap();
        })
        .await
        .unwrap();
        let updated = DnsForwarder::wait(receiver).await.unwrap();
        assert_eq!(resolve_via_gateway(&updated).await, Some(second_ip));
    }

    #[tokio::test]
    async fn multi_tenant_resolver_rejects_unsafe_live_settings() {
        let updates = DnsConfigHandle::default();
        let gateway = Ipv4Addr::new(10, 0, 0, 1);
        let _receiver = DnsForwarder::spawn(
            &tokio::runtime::Handle::current(),
            updates.clone(),
            Arc::new(NormalizedDnsConfig::from_config(Default::default())),
            Arc::new(HashSet::from([IpAddr::V4(gateway)])),
            NetworkPolicyHandle::new(NetworkPolicy::allow_all()),
            Some(Arc::new(NetworkPolicy::from_profiles([
                NetworkProfile::Public,
            ]))),
            Arc::new(SharedState::new(4)),
            GatewayIps {
                ipv4: Some(gateway),
                ipv6: None,
            },
        );
        for unsafe_config in [
            crate::config::DnsConfig {
                rebind_protection: false,
                ..Default::default()
            },
            crate::config::DnsConfig {
                nameservers: vec!["127.0.0.1:53".parse().unwrap()],
                ..Default::default()
            },
        ] {
            assert_eq!(
                updates.replace(unsafe_config).await.unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
    }

    #[tokio::test]
    async fn multi_tenant_resolver_preserves_operator_nameservers_on_timeout_edit() {
        let answer_ip = Ipv4Addr::new(93, 184, 216, 34);
        let (operator_addr, _) = responding_udp(answer_ip).await;
        let operator_ns: crate::dns::Nameserver = operator_addr.to_string().parse().unwrap();
        let boot_config = crate::config::DnsConfig {
            nameservers: vec![operator_ns.clone()],
            query_timeout_ms: 5000,
            rebind_protection: true,
        };
        let updates = DnsConfigHandle::default();
        let gateway = Ipv4Addr::new(10, 0, 0, 1);
        let receiver = DnsForwarder::spawn(
            &tokio::runtime::Handle::current(),
            updates.clone(),
            Arc::new(NormalizedDnsConfig::from_config(boot_config)),
            Arc::new(HashSet::from([IpAddr::V4(gateway)])),
            NetworkPolicyHandle::new(NetworkPolicy::allow_all()),
            Some(Arc::new(NetworkPolicy::from_profiles([
                NetworkProfile::Public,
            ]))),
            Arc::new(SharedState::new(4)),
            GatewayIps {
                ipv4: Some(gateway),
                ipv6: None,
            },
        );
        let initial = DnsForwarder::wait(receiver.clone()).await.unwrap();
        assert_eq!(resolve_via_gateway(&initial).await, Some(answer_ip));

        // Updating only the timeout while preserving the operator's resolvers succeeds.
        updates
            .replace(crate::config::DnsConfig {
                nameservers: vec![operator_ns],
                query_timeout_ms: 2500,
                rebind_protection: true,
            })
            .await
            .unwrap();
        let updated = DnsForwarder::wait(receiver).await.unwrap();
        assert_eq!(resolve_via_gateway(&updated).await, Some(answer_ip));

        // Clearing or replacing operator resolvers is still denied.
        for unsafe_config in [
            crate::config::DnsConfig {
                nameservers: Vec::new(),
                query_timeout_ms: 2500,
                rebind_protection: true,
            },
            crate::config::DnsConfig {
                nameservers: vec!["127.0.0.1:53".parse().unwrap()],
                query_timeout_ms: 2500,
                rebind_protection: true,
            },
        ] {
            assert_eq!(
                updates.replace(unsafe_config).await.unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
    }

    /// Resolve `example.com` through the gateway path on `transport` and
    /// return the response code the forwarder produced.
    async fn gateway_response_code(forwarder: &DnsForwarder, transport: Transport) -> ResponseCode {
        let query = make_query("example.com.", RecordType::A);
        let raw = query.to_bytes().expect("encode query");
        let gateway: IpAddr = "10.0.0.1".parse().unwrap();
        let bytes = forwarder
            .forward(&raw, Some(gateway), transport, None)
            .await
            .expect("forwarder should answer");
        Message::from_bytes(&bytes)
            .expect("parse response")
            .metadata
            .response_code
    }

    /// Each query is checked against the snapshot it loads, so a policy
    /// update takes effect from the next query onward and a query already in
    /// flight keeps one consistent verdict.
    #[tokio::test]
    async fn dns_queries_follow_a_live_policy_swap() {
        let (upstream, _) = responding_udp(Ipv4Addr::new(93, 184, 216, 34)).await;
        let forwarder = forwarder_over(&[upstream]).await;

        assert_eq!(
            gateway_response_code(&forwarder, Transport::Udp).await,
            ResponseCode::NoError
        );

        forwarder.network_policy.replace(NetworkPolicy::none());

        // NXDOMAIN, not SERVFAIL: the deny is synthesized before any upstream
        // is selected. TCP DNS shares this forwarder and must load the policy
        // the same way the UDP path does.
        for transport in [Transport::Udp, Transport::Tcp] {
            assert_eq!(
                gateway_response_code(&forwarder, transport).await,
                ResponseCode::NXDomain,
                "{transport:?} queries must honor the updated policy",
            );
        }

        forwarder
            .network_policy
            .replace(NetworkPolicy::from_profiles([NetworkProfile::Public]));
        assert_eq!(
            gateway_response_code(&forwarder, Transport::Udp).await,
            ResponseCode::NoError
        );
    }

    #[tokio::test]
    async fn proxy_domain_resolution_bypasses_guest_filters() {
        let expected = Ipv4Addr::new(10, 0, 0, 7);
        let (upstream, hits) = responding_udp(expected).await;
        let mut forwarder = forwarder_over(&[upstream]).await;
        let forwarder_mut = Arc::get_mut(&mut forwarder).expect("unique test forwarder");
        forwarder_mut.network_policy = NetworkPolicyHandle::new(NetworkPolicy::none());
        forwarder_mut.config = Arc::new(NormalizedDnsConfig {
            rebind_protection: true,
            nameservers: Vec::new(),
            query_timeout: Duration::from_millis(300),
        });

        assert_eq!(
            forwarder
                .resolve_proxy_domain("relay.example.com")
                .await
                .unwrap(),
            vec![IpAddr::V4(expected)]
        );
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    /// The reported bug: only the first upstream was ever tried, so an
    /// unusable first nameserver made every lookup fail even though a
    /// later one worked. The guest is handed the gateway as its only
    /// nameserver, so it cannot try the rest itself.
    #[tokio::test]
    async fn configured_upstream_falls_over_to_the_next_on_timeout() {
        let dead = blackhole_udp().await;
        let (live, live_hits) = responding_udp(Ipv4Addr::new(93, 184, 216, 34)).await;

        let forwarder = forwarder_over(&[dead, live]).await;

        assert_eq!(
            resolve_via_gateway(&forwarder).await,
            Some(Ipv4Addr::new(93, 184, 216, 34)),
            "a stalled first upstream must fall over to the next one"
        );
        assert_eq!(
            live_hits.load(Ordering::SeqCst),
            1,
            "the working upstream should have been queried exactly once"
        );
    }

    /// The other half of the reported reproduction: with the order
    /// reversed the lookup already worked. It must keep working, and a
    /// query the first upstream answers must not be sent to the rest.
    ///
    /// The second upstream answers too (with a different address) rather
    /// than being a black hole, so this fails if the forwarder fans out.
    /// With a silent second server the fan-out is invisible: the reply
    /// never arrives, so the answer and the first server's hit count are
    /// identical either way.
    #[tokio::test]
    async fn first_usable_upstream_answers_without_consulting_the_rest() {
        let (first, first_hits) = responding_udp(Ipv4Addr::new(198, 51, 100, 7)).await;
        let (second, second_hits) = responding_udp(Ipv4Addr::new(198, 51, 100, 8)).await;

        let forwarder = forwarder_over(&[first, second]).await;

        assert_eq!(
            resolve_via_gateway(&forwarder).await,
            Some(Ipv4Addr::new(198, 51, 100, 7)),
            "the answer must come from the first upstream"
        );
        assert_eq!(
            first_hits.load(Ordering::SeqCst),
            1,
            "a query answered by the first upstream must not be re-sent"
        );
        assert_eq!(
            second_hits.load(Ordering::SeqCst),
            0,
            "later upstreams must not be consulted once one answers"
        );
    }

    /// Failover walks the whole list, not just one extra server.
    #[tokio::test]
    async fn configured_upstreams_fall_over_past_several_dead_servers() {
        let first = blackhole_udp().await;
        let second = blackhole_udp().await;
        let (live, _) = responding_udp(Ipv4Addr::new(203, 0, 113, 5)).await;

        let forwarder = forwarder_over(&[first, second, live]).await;

        assert_eq!(
            resolve_via_gateway(&forwarder).await,
            Some(Ipv4Addr::new(203, 0, 113, 5))
        );
    }

    #[tokio::test]
    async fn rotating_dns_replies_retain_addresses_for_the_shortest_relevant_ttl() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream = socket.local_addr().unwrap();
        let first = [
            Ipv4Addr::new(93, 184, 216, 1),
            Ipv4Addr::new(93, 184, 216, 2),
        ];
        let second = [
            Ipv4Addr::new(93, 184, 216, 3),
            Ipv4Addr::new(93, 184, 216, 4),
        ];
        let server = tokio::spawn(async move {
            let mut buf = [0; 4096];
            // The first answer is limited by its CNAME TTL; the second by
            // its shortest address TTL. Longer-lived records share that limit.
            for (addresses, alias_ttl, address_ttls) in
                [(first, 2, [30, 40]), (second, 30, [4, 40])]
            {
                let (len, peer) = socket.recv_from(&mut buf).await.unwrap();
                let query = Message::from_bytes(&buf[..len]).unwrap();
                let mut response = make_response(&query);
                let canonical = Name::from_ascii("cdn.example.net.").unwrap();
                response.add_answer(Record::from_rdata(
                    query.queries[0].name().clone(),
                    alias_ttl,
                    RData::CNAME(CNAME(canonical.clone())),
                ));
                for (address, ttl) in addresses.into_iter().zip(address_ttls) {
                    response.add_answer(Record::from_rdata(
                        canonical.clone(),
                        ttl,
                        RData::A(A::from(address)),
                    ));
                }
                socket
                    .send_to(&response.to_bytes().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });
        let forwarder = forwarder_over(&[upstream]).await;
        for expected in [first[0], second[0]] {
            assert_eq!(resolve_via_gateway(&forwarder).await, Some(expected));
        }
        server.await.unwrap();

        let matches = |addr: Ipv4Addr| {
            forwarder
                .shared
                .any_resolved_hostname(addr.into(), |host| host == "example.com")
        };
        for address in first.into_iter().chain(second) {
            assert!(matches(address), "both DNS answers must remain usable");
        }

        // SharedState uses the real monotonic clock. Poll observable expiry;
        // the timeout is only a hang watchdog, not proof of expiration.
        tokio::time::timeout(Duration::from_secs(10), async {
            while first.into_iter().any(&matches) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("CNAME TTL must expire both first-answer addresses");
        // Do not require the later answer to still be live here: a delayed
        // test task may resume after both deadlines. Independent per-binding
        // expiry is covered with explicit timestamps in TtlReverseIndex tests.
        tokio::time::timeout(Duration::from_secs(10), async {
            while second.into_iter().any(&matches) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("shortest address TTL must expire both second-answer addresses");
    }

    #[tokio::test]
    async fn reconnect_revalidation_requires_fresh_policy_filtered_dns() {
        use crate::policy::{EgressEvaluation, HostnameSource};

        for source in [
            HostnameSource::Sni("example.com"),
            HostnameSource::CacheOnly,
        ] {
            for outcome in [
                "same",
                "changed",
                "nxdomain",
                "servfail",
                "timeout",
                "rebind",
                "explicit-deny",
                "unobserved",
                "wrong-sni",
                "suffix",
            ] {
                let source = if outcome == "wrong-sni" {
                    HostnameSource::Sni("unlisted.example")
                } else {
                    source
                };
                let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let upstream = socket.local_addr().unwrap();
                let address: IpAddr = "198.51.100.23".parse().unwrap();
                let returned = if outcome == "changed" {
                    Ipv4Addr::new(198, 51, 100, 24)
                } else if outcome == "rebind" {
                    Ipv4Addr::new(10, 0, 0, 7)
                } else {
                    Ipv4Addr::new(198, 51, 100, 23)
                };
                let hits = Arc::new(AtomicUsize::new(0));
                let server_hits = hits.clone();
                let rcode = match outcome {
                    "nxdomain" => ResponseCode::NXDomain,
                    "servfail" => ResponseCode::ServFail,
                    _ => ResponseCode::NoError,
                };
                let silent = outcome == "timeout";
                let server = tokio::spawn(async move {
                    let mut buf = [0; 4096];
                    loop {
                        let (len, peer) = socket.recv_from(&mut buf).await.unwrap();
                        server_hits.fetch_add(1, Ordering::SeqCst);
                        if silent {
                            continue;
                        }
                        let query = Message::from_bytes(&buf[..len]).unwrap();
                        let mut response = make_response(&query);
                        response.metadata.response_code = rcode;
                        if rcode == ResponseCode::NoError {
                            response.add_answer(Record::from_rdata(
                                query.queries[0].name().clone(),
                                60,
                                RData::A(A::from(returned)),
                            ));
                        }
                        socket
                            .send_to(&response.to_bytes().unwrap(), peer)
                            .await
                            .unwrap();
                    }
                });
                let mut forwarder = forwarder_over(&[upstream]).await;
                let inner = Arc::get_mut(&mut forwarder).unwrap();
                let mut policy = if outcome == "suffix" {
                    NetworkPolicy::none()
                        .allow_domain_suffix("example.com")
                        .unwrap()
                } else {
                    NetworkPolicy::none().allow_domain("example.com").unwrap()
                };
                if outcome == "explicit-deny" {
                    policy.rules.insert(
                        0,
                        Rule::deny_egress(Destination::Cidr("0.0.0.0/0".parse().unwrap())),
                    );
                }
                inner.network_policy = NetworkPolicyHandle::new(policy.clone());
                inner.config = Arc::new(NormalizedDnsConfig {
                    rebind_protection: outcome == "rebind",
                    nameservers: Vec::new(),
                    query_timeout: Duration::from_millis(300),
                });
                let dst = SocketAddr::new(
                    if outcome == "rebind" {
                        returned.into()
                    } else {
                        address
                    },
                    443,
                );
                let (_sender, handle) = watch::channel(Some(forwarder.clone()));
                if outcome != "unobserved" {
                    // Let the live binding expire and clean it up. SNI must
                    // be sufficient to revalidate without retaining DNS history.
                    assert!(forwarder.shared.cache_resolved_hostname(
                        "example.com",
                        ResolvedHostnameFamily::Ipv4,
                        [dst.ip()],
                        Duration::from_millis(20)
                    ));
                    if !matches!(outcome, "explicit-deny" | "wrong-sni") {
                        assert_eq!(
                            policy
                                .evaluate_tcp_egress(dst, &forwarder.shared, source, &handle)
                                .await,
                            (EgressEvaluation::Allow, true)
                        );
                        assert_eq!(
                            hits.load(Ordering::SeqCst),
                            0,
                            "live bindings need no DNS refresh"
                        );
                    }
                    tokio::time::timeout(Duration::from_secs(2), async {
                        while forwarder
                            .shared
                            .any_resolved_hostname(dst.ip(), |name| name == "example.com")
                        {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    })
                    .await
                    .unwrap();
                    forwarder.shared.cleanup_resolved_hostnames();
                }
                let syn = policy.evaluate_egress_with_source(
                    dst,
                    Protocol::Tcp,
                    &forwarder.shared,
                    HostnameSource::Deferred,
                );
                assert_eq!(
                    syn,
                    if outcome == "explicit-deny" {
                        EgressEvaluation::Deny
                    } else {
                        EgressEvaluation::DeferUntilHostname
                    },
                    "SYN admission: {outcome}"
                );
                assert_eq!(
                    policy.evaluate_egress_with_source(
                        dst,
                        Protocol::Tcp,
                        &forwarder.shared,
                        source
                    ),
                    EgressEvaluation::Deny,
                    "a missing DNS binding cannot authorize by itself"
                );

                let (result, allowed_by_hostname) = policy
                    .evaluate_tcp_egress(dst, &forwarder.shared, source, &handle)
                    .await;
                let has_sni = matches!(source, HostnameSource::Sni(_));
                let allowed = has_sni && matches!(outcome, "same" | "suffix" | "unobserved");
                assert_eq!(
                    result,
                    if allowed {
                        EgressEvaluation::Allow
                    } else {
                        EgressEvaluation::Deny
                    },
                    "source={}, outcome={outcome}",
                    source.label()
                );
                assert_eq!(allowed_by_hostname, allowed, "revalidated rule provenance");
                // No SNI means there is no hostname to revalidate. Explicit
                // IP denies must also remain final without asking DNS.
                if !has_sni || matches!(outcome, "explicit-deny" | "wrong-sni") {
                    assert_eq!(hits.load(Ordering::SeqCst), 0);
                } else {
                    assert!(hits.load(Ordering::SeqCst) >= 1);
                }
                if has_sni && matches!(outcome, "nxdomain" | "servfail") {
                    assert_eq!(
                        policy
                            .evaluate_tcp_egress(dst, &forwarder.shared, source, &handle)
                            .await,
                        (EgressEvaluation::Deny, false)
                    );
                    assert_eq!(
                        hits.load(Ordering::SeqCst),
                        2,
                        "negative replies must permit a later revalidation attempt"
                    );
                }
                server.abort();
            }
        }
    }

    #[tokio::test]
    async fn negative_revalidation_keeps_a_concurrent_positive_answer() {
        for guest_lookup in [false, true] {
            for response_code in [
                ResponseCode::NXDomain,
                ResponseCode::ServFail,
                ResponseCode::NoError,
            ] {
                let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let upstream = socket.local_addr().unwrap();
                let address: IpAddr = "198.51.100.23".parse().unwrap();
                let (started_tx, started_rx) = tokio::sync::oneshot::channel();
                let (release_tx, release_rx) = tokio::sync::oneshot::channel();
                let server = tokio::spawn(async move {
                    let mut buf = [0; 4096];
                    let (len, negative_peer) = socket.recv_from(&mut buf).await.unwrap();
                    let negative_query = Message::from_bytes(&buf[..len]).unwrap();
                    started_tx.send(()).unwrap();

                    let (len, positive_peer) = socket.recv_from(&mut buf).await.unwrap();
                    let positive_query = Message::from_bytes(&buf[..len]).unwrap();
                    let mut positive = make_response(&positive_query);
                    positive.add_answer(Record::from_rdata(
                        positive_query.queries[0].name().clone(),
                        60,
                        RData::A(A::from(Ipv4Addr::new(198, 51, 100, 23))),
                    ));
                    socket
                        .send_to(&positive.to_bytes().unwrap(), positive_peer)
                        .await
                        .unwrap();

                    // The positive lookup has returned and cached its answer
                    // before the negative response is allowed to arrive.
                    release_rx.await.unwrap();
                    let mut negative = make_response(&negative_query);
                    negative.metadata.response_code = response_code;
                    socket
                        .send_to(&negative.to_bytes().unwrap(), negative_peer)
                        .await
                        .unwrap();
                });
                let forwarder = forwarder_over(&[upstream]).await;
                let negative_forwarder = forwarder.clone();
                let negative = tokio::spawn(async move {
                    negative_forwarder
                        .revalidate_hostname("example.com", address)
                        .await
                });
                started_rx.await.unwrap();
                if guest_lookup {
                    assert_eq!(
                        resolve_via_gateway(&forwarder).await,
                        Some(Ipv4Addr::new(198, 51, 100, 23))
                    );
                } else {
                    assert!(forwarder.revalidate_hostname("example.com", address).await);
                }
                release_tx.send(()).unwrap();

                assert!(
                    !negative.await.unwrap(),
                    "a negative reply must deny its own reconnect"
                );
                assert!(
                    forwarder
                        .shared
                        .any_resolved_hostname(address, |name| name == "example.com"),
                    "negative revalidation erased the other lookup: guest={guest_lookup}, rcode={response_code:?}"
                );
                server.await.unwrap();
            }
        }
    }

    #[tokio::test]
    async fn concurrent_reconnects_all_remain_policy_checked() {
        use crate::policy::{EgressEvaluation, HostnameSource};

        let address = Ipv4Addr::new(198, 51, 100, 23);
        let (upstream, hits) = responding_udp(address).await;
        let forwarder = forwarder_over(&[upstream]).await;
        let policy = NetworkPolicy::none().allow_domain("example.com").unwrap();
        let (_sender, handle) = watch::channel(Some(forwarder.clone()));
        forwarder.shared.cache_resolved_hostname(
            "example.com",
            ResolvedHostnameFamily::Ipv4,
            [address.into()],
            Duration::ZERO,
        );
        let dst = SocketAddr::new(address.into(), 443);
        let results = futures::future::join_all((0..8).map(|_| {
            policy.evaluate_tcp_egress(
                dst,
                &forwarder.shared,
                HostnameSource::Sni("example.com"),
                &handle,
            )
        }))
        .await;

        assert!(
            results
                .into_iter()
                .all(|result| result == (EgressEvaluation::Allow, true))
        );
        let dns_queries = hits.load(Ordering::SeqCst);
        assert!((1..=8).contains(&dns_queries));
    }

    #[tokio::test]
    async fn reconnect_revalidation_selects_the_normalized_address_family() {
        use crate::policy::{EgressEvaluation, HostnameSource};

        for address in ["2001:db8::23", "::ffff:198.51.100.23"] {
            let address: IpAddr = address.parse().unwrap();
            let normalized = normalize_ip_addr(address);
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let upstream = socket.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let mut buf = [0; 4096];
                let (len, peer) = socket.recv_from(&mut buf).await.unwrap();
                let query = Message::from_bytes(&buf[..len]).unwrap();
                let (record_type, data) = match normalized {
                    IpAddr::V4(ip) => (RecordType::A, RData::A(A::from(ip))),
                    IpAddr::V6(ip) => (RecordType::AAAA, RData::AAAA(AAAA::from(ip))),
                };
                assert_eq!(query.queries[0].query_type(), record_type);
                let mut response = make_response(&query);
                response.add_answer(Record::from_rdata(
                    query.queries[0].name().clone(),
                    60,
                    data,
                ));
                socket
                    .send_to(&response.to_bytes().unwrap(), peer)
                    .await
                    .unwrap();
            });
            let mut forwarder = forwarder_over(&[upstream]).await;
            Arc::get_mut(&mut forwarder).unwrap().gateway.ipv6 = Some("fd00::1".parse().unwrap());
            forwarder.shared.cache_resolved_hostname(
                "example.com",
                ResolvedHostnameFamily::Ipv6,
                [address],
                Duration::ZERO,
            );
            let (_sender, handle) = watch::channel(Some(forwarder.clone()));
            let policy = NetworkPolicy::none().allow_domain("example.com").unwrap();

            assert_eq!(
                policy
                    .evaluate_tcp_egress(
                        SocketAddr::new(address, 443),
                        &forwarder.shared,
                        HostnameSource::Sni("example.com"),
                        &handle
                    )
                    .await,
                (EgressEvaluation::Allow, true)
            );
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn reconnect_revalidation_retries_truncated_dns_over_tcp() {
        use crate::policy::{EgressEvaluation, HostnameSource};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = udp.local_addr().unwrap();
        let tcp = tokio::net::TcpListener::bind(address).await.unwrap();
        let server = tokio::spawn(async move {
            let mut buf = [0; 4096];
            let (len, peer) = udp.recv_from(&mut buf).await.unwrap();
            let query = Message::from_bytes(&buf[..len]).unwrap();
            udp.send_to(&build_truncated_response(&query).unwrap(), peer)
                .await
                .unwrap();

            let (mut stream, _) = tcp.accept().await.unwrap();
            let len = stream.read_u16().await.unwrap();
            let mut raw = vec![0; usize::from(len)];
            stream.read_exact(&mut raw).await.unwrap();
            let query = Message::from_bytes(&raw).unwrap();
            let mut response = make_response(&query);
            response.add_answer(Record::from_rdata(
                query.queries[0].name().clone(),
                60,
                RData::A(A::from(Ipv4Addr::new(198, 51, 100, 23))),
            ));
            let raw = response.to_bytes().unwrap();
            stream.write_u16(raw.len() as u16).await.unwrap();
            stream.write_all(&raw).await.unwrap();
        });
        let forwarder = forwarder_over(&[address]).await;
        let destination: SocketAddr = "198.51.100.23:443".parse().unwrap();
        forwarder.shared.cache_resolved_hostname(
            "example.com",
            ResolvedHostnameFamily::Ipv4,
            [destination.ip()],
            Duration::ZERO,
        );
        let (_sender, handle) = watch::channel(Some(forwarder.clone()));
        let policy = NetworkPolicy::none().allow_domain("example.com").unwrap();

        let result = tokio::time::timeout(
            Duration::from_secs(2),
            policy.evaluate_tcp_egress(
                destination,
                &forwarder.shared,
                HostnameSource::Sni("example.com"),
                &handle,
            ),
        )
        .await
        .unwrap();

        assert_eq!(result, (EgressEvaluation::Allow, true));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn full_hostname_cache_rejects_dns_answers_without_losing_live_bindings() {
        use crate::netstack::shared::{MAX_BINDINGS_PER_HOSTNAME, MAX_RESOLVED_HOSTNAME_BINDINGS};

        for hostname_full in [true, false] {
            let answer = Ipv4Addr::new(93, 184, 216, 34);
            let (upstream, hits) = responding_udp(answer).await;
            let forwarder = forwarder_over(&[upstream]).await;
            let old: IpAddr = "93.184.216.35".parse().unwrap();
            assert!(forwarder.shared.cache_resolved_hostname(
                "example.com",
                ResolvedHostnameFamily::Ipv4,
                [old],
                Duration::from_secs(60),
            ));
            let freed_domain = if hostname_full {
                // Mixed case and a trailing dot must share the same quota, and
                // AAAA bindings must count against the next A answer's allowance.
                assert!(
                    forwarder.shared.cache_resolved_hostname(
                        "EXAMPLE.COM.",
                        ResolvedHostnameFamily::Ipv6,
                        (1..MAX_BINDINGS_PER_HOSTNAME)
                            .map(|n| IpAddr::V6(std::net::Ipv6Addr::from(n as u128))),
                        Duration::from_secs(60),
                    )
                );
                "example.com"
            } else {
                // Spread bindings across hostnames to hit the sandbox limit
                // without overflowing any individual hostname quota.
                let mut remaining = MAX_RESOLVED_HOSTNAME_BINDINGS - 1;
                let mut n = 0;
                while remaining > 0 {
                    let count = remaining.min(MAX_BINDINGS_PER_HOSTNAME);
                    assert!(forwarder.shared.cache_resolved_hostname(
                        &format!("fill-{n}.example"),
                        ResolvedHostnameFamily::Ipv6,
                        (1..=count).map(|ip| IpAddr::V6(std::net::Ipv6Addr::from(ip as u128))),
                        Duration::from_secs(60),
                    ));
                    remaining -= count;
                    n += 1;
                }
                "fill-0.example"
            };
            assert!(
                forwarder.shared.cache_resolved_hostname(
                    "example.com",
                    ResolvedHostnameFamily::Ipv4,
                    [old, old],
                    Duration::from_secs(120),
                ),
                "duplicates and refreshes must fit at either limit"
            );
            let query = make_query("example.com.", RecordType::A);
            let raw = query.to_bytes().unwrap();
            let bytes = forwarder
                .forward(
                    &raw,
                    Some("10.0.0.1".parse().unwrap()),
                    Transport::Udp,
                    None,
                )
                .await
                .expect("capacity failure response");
            let response = Message::from_bytes(&bytes).unwrap();
            assert_eq!(
                hits.load(Ordering::SeqCst),
                1,
                "upstream supplied an answer"
            );
            assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
            assert_eq!(response.metadata.id, query.metadata.id);
            assert!(response.answers.is_empty());
            assert!(
                forwarder
                    .shared
                    .any_resolved_hostname(old, |h| h == "example.com")
            );
            assert!(
                !forwarder
                    .shared
                    .any_resolved_hostname(answer.into(), |_| true)
            );

            // A full hostname quota must not block another hostname. A full
            // sandbox still rejects new bindings, regardless of hostname.
            let unrelated_query = make_query("unrelated.example.", RecordType::A)
                .to_bytes()
                .unwrap();
            let unrelated_bytes = forwarder
                .forward(
                    &unrelated_query,
                    Some("10.0.0.1".parse().unwrap()),
                    Transport::Udp,
                    None,
                )
                .await
                .unwrap();
            let unrelated = Message::from_bytes(&unrelated_bytes).unwrap();
            assert_eq!(
                unrelated.metadata.response_code,
                if hostname_full {
                    ResponseCode::NoError
                } else {
                    ResponseCode::ServFail
                }
            );
            assert_eq!(
                forwarder
                    .shared
                    .any_resolved_hostname(answer.into(), |h| h == "unrelated.example"),
                hostname_full
            );

            forwarder
                .shared
                .clear_resolved_hostname(freed_domain, ResolvedHostnameFamily::Ipv6);
            assert_eq!(resolve_via_gateway(&forwarder).await, Some(answer));
            assert!(
                forwarder
                    .shared
                    .any_resolved_hostname(old, |h| h == "example.com")
            );
            assert!(
                forwarder
                    .shared
                    .any_resolved_hostname(answer.into(), |h| h == "example.com")
            );
        }
    }

    /// When every upstream is unusable the guest still gets a definite
    /// failure rather than a hang.
    #[tokio::test]
    async fn all_upstreams_unusable_yields_servfail() {
        let first = blackhole_udp().await;
        let second = blackhole_udp().await;

        let forwarder = forwarder_over(&[first, second]).await;

        let query = make_query("example.com.", RecordType::A);
        let raw = query.to_bytes().expect("encode query");
        let gateway: IpAddr = "10.0.0.1".parse().unwrap();
        let bytes = forwarder
            .forward(&raw, Some(gateway), Transport::Udp, None)
            .await
            .expect("a synthesized response");
        let msg = Message::from_bytes(&bytes).expect("parse response");
        assert_eq!(msg.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(msg.metadata.id, 0x4242, "guest transaction id is preserved");
    }

    fn make_response(query: &Message) -> Message {
        let mut response = Message::response(query.metadata.id, query.metadata.op_code);
        response.metadata.response_code = ResponseCode::NoError;
        response.metadata.recursion_available = true;
        response.add_query(query.queries[0].clone());
        response
    }

    #[test]
    fn rebind_filter_allows_private_answers_for_private_profile() {
        let policy = NetworkPolicy::from_profiles([NetworkProfile::Private]);
        let shared = SharedState::new(4);
        assert!(policy_allows_rebind_address(
            &policy,
            &shared,
            "10.20.30.40".parse().unwrap()
        ));
    }

    #[test]
    fn platform_public_floor_rejects_tenant_allowed_private_dns_answer() {
        let tenant = NetworkPolicy::from_profiles([NetworkProfile::Private]);
        let platform = NetworkPolicy::from_profiles([NetworkProfile::Public]);
        let shared = SharedState::new(4);

        assert!(!policies_allow_rebind_address(
            &tenant,
            Some(&platform),
            &shared,
            "10.0.0.7".parse().unwrap(),
        ));
    }

    #[test]
    fn rebind_filter_rejects_private_answers_for_public_profile() {
        let policy = NetworkPolicy::from_profiles([NetworkProfile::Public]);
        let shared = SharedState::new(4);
        assert!(!policy_allows_rebind_address(
            &policy,
            &shared,
            "10.20.30.40".parse().unwrap()
        ));
    }

    #[test]
    fn rebind_filter_rejects_unspecified_answers_for_public_profile() {
        let policy = NetworkPolicy::from_profiles([NetworkProfile::Public]);
        let shared = SharedState::new(4);
        for addr in ["0.0.0.0", "::"] {
            assert!(
                !policy_allows_rebind_address(&policy, &shared, addr.parse().unwrap()),
                "expected {addr} to remain blocked by rebind protection"
            );
        }
    }

    #[test]
    fn rebind_filter_remains_enabled_for_allow_all_default() {
        let policy = NetworkPolicy::allow_all();
        let shared = SharedState::new(4);
        assert!(!policy_allows_rebind_address(
            &policy,
            &shared,
            "10.20.30.40".parse().unwrap()
        ));
    }

    #[test]
    fn rebind_filter_does_not_treat_explicit_any_as_private_intent() {
        let policy = NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![Rule::allow_egress(Destination::Any)],
        };
        let shared = SharedState::new(4);
        assert!(!policy_allows_rebind_address(
            &policy,
            &shared,
            "10.20.30.40".parse().unwrap()
        ));
    }

    #[test]
    fn rebind_filter_honors_ordered_deny_before_private_allow() {
        let mut policy = NetworkPolicy::from_profiles([NetworkProfile::Private]);
        policy.rules.insert(
            0,
            Rule {
                direction: crate::policy::Direction::Egress,
                destination: Destination::Cidr("10.20.30.40/32".parse().unwrap()),
                protocols: Vec::new(),
                ports: Vec::new(),
                action: Action::Deny,
            },
        );
        let shared = SharedState::new(4);
        assert!(!policy_allows_rebind_address(
            &policy,
            &shared,
            "10.20.30.40".parse().unwrap()
        ));
    }

    #[test]
    fn build_status_response_preserves_header_and_question() {
        let query = make_query("slack.com.", RecordType::AAAA);
        let bytes = build_status_response(&query, ResponseCode::Refused).expect("built");
        let msg = Message::from_bytes(&bytes).expect("parse response");
        assert_eq!(msg.metadata.id, 0x4242);
        assert_eq!(msg.metadata.response_code, ResponseCode::Refused);
        assert_eq!(msg.metadata.message_type, MessageType::Response);
        assert_eq!(msg.metadata.op_code, OpCode::Query);
        assert!(msg.metadata.recursion_desired);
        assert!(msg.metadata.recursion_available);
        assert_eq!(msg.queries.len(), 1);
        assert_eq!(msg.queries[0].query_type(), RecordType::AAAA);
        assert_eq!(msg.answers.len(), 0);
    }

    #[test]
    fn build_status_response_servfail_variant() {
        let query = make_query("example.com.", RecordType::A);
        let bytes = build_status_response(&query, ResponseCode::ServFail).expect("built");
        let msg = Message::from_bytes(&bytes).expect("parse response");
        assert_eq!(msg.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(msg.answers.len(), 0);
    }

    #[test]
    fn single_question_rejects_multi_question_packets() {
        let mut query = make_query("example.com.", RecordType::A);
        let mut extra = Query::new();
        extra.set_name(Name::from_ascii("other.example.").unwrap());
        extra.set_query_type(RecordType::AAAA);
        extra.set_query_class(DNSClass::IN);
        query.add_query(extra);

        assert!(matches!(
            single_question(&query),
            Err(ResponseCode::FormErr)
        ));

        let bytes = build_status_response(&query, ResponseCode::FormErr).expect("built");
        let msg = Message::from_bytes(&bytes).expect("parse response");
        assert_eq!(msg.metadata.response_code, ResponseCode::FormErr);
        assert_eq!(msg.queries.len(), 1);
        assert_eq!(msg.queries[0].query_type(), RecordType::A);
    }

    /// Policy denials synthesize NXDOMAIN (not REFUSED) so stub resolvers
    /// fail closed immediately instead of falling back to an unreachable
    /// next nameserver under deny-by-default egress.
    #[test]
    fn build_status_response_nxdomain_variant() {
        let query = make_query("example.com.", RecordType::A);
        let bytes = build_status_response(&query, ResponseCode::NXDomain).expect("built");
        let msg = Message::from_bytes(&bytes).expect("parse response");
        assert_eq!(msg.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(msg.answers.len(), 0);
        assert_eq!(msg.queries.len(), 1);
    }

    #[test]
    fn build_status_response_noerror_variant_is_nodata() {
        let query = make_query("example.com.", RecordType::AAAA);
        let bytes = build_status_response(&query, ResponseCode::NoError).expect("built");
        let msg = Message::from_bytes(&bytes).expect("parse response");
        assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
        assert_eq!(msg.answers.len(), 0);
        assert_eq!(msg.queries.len(), 1);
        assert_eq!(msg.queries[0].query_type(), RecordType::AAAA);
    }

    #[test]
    fn build_truncated_response_sets_tc_and_keeps_question() {
        let query = make_query("example.com.", RecordType::TXT);
        let bytes = build_truncated_response(&query).expect("built");
        let msg = Message::from_bytes(&bytes).expect("parse response");
        assert_eq!(msg.metadata.id, 0x4242);
        assert_eq!(msg.metadata.message_type, MessageType::Response);
        assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
        assert!(msg.metadata.truncation, "TC bit should be set");
        assert_eq!(msg.queries.len(), 1);
        assert_eq!(msg.queries[0].query_type(), RecordType::TXT);
        assert!(msg.answers.is_empty());
    }

    /// EDNS OPT pass-through (#2): a query parsed back from wire bytes
    /// must still expose the OPT record so the guest's advertised UDP
    /// buffer size + DO bit reach upstream.
    #[test]
    fn edns_opt_round_trips_through_wire() {
        let mut query = make_query("example.com.", RecordType::A);
        let mut edns = Edns::new();
        edns.set_max_payload(4096);
        edns.set_dnssec_ok(true);
        edns.set_version(0);
        query.edns = Some(edns);

        let bytes = query.to_bytes().expect("serialize");
        let parsed = Message::from_bytes(&bytes).expect("parse");

        let opt = parsed.edns.as_ref().expect("OPT preserved");
        assert_eq!(opt.max_payload(), 4096);
        assert!(opt.flags().dnssec_ok, "DO bit preserved");
        // Message::max_payload returns OPT value (clamped to 512 floor).
        assert_eq!(parsed.max_payload(), 4096);
    }

    /// Without EDNS OPT, the guest's advertised buffer defaults to 512
    /// (RFC 1035), which gates the truncation logic.
    #[test]
    fn max_payload_defaults_to_512_without_opt() {
        let query = make_query("example.com.", RecordType::A);
        assert!(query.edns.is_none());
        assert_eq!(query.max_payload(), 512);
    }

    #[test]
    fn inactive_query_family_detects_missing_ipv6_gateway() {
        let gateway = GatewayIps {
            ipv4: Some(std::net::Ipv4Addr::new(172, 16, 0, 1)),
            ipv6: None,
        };

        assert_eq!(
            inactive_query_family(RecordType::AAAA, gateway),
            Some(ResolvedHostnameFamily::Ipv6)
        );
        assert_eq!(inactive_query_family(RecordType::A, gateway), None);
    }

    #[test]
    fn inactive_query_family_detects_missing_ipv4_gateway() {
        let gateway = GatewayIps {
            ipv4: None,
            ipv6: Some("fd42:6d73:62::1".parse().unwrap()),
        };

        assert_eq!(
            inactive_query_family(RecordType::A, gateway),
            Some(ResolvedHostnameFamily::Ipv4)
        );
        assert_eq!(inactive_query_family(RecordType::AAAA, gateway), None);
    }

    #[test]
    fn inactive_query_family_ignores_non_address_queries() {
        let gateway = GatewayIps {
            ipv4: None,
            ipv6: None,
        };

        assert_eq!(inactive_query_family(RecordType::MX, gateway), None);
    }

    #[test]
    fn extract_addrs_and_ttl_ignores_unrelated_answers() {
        let query = make_query("example.com.", RecordType::A);
        let mut response = make_response(&query);
        response.add_answer(Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            30,
            RData::A(A::from(std::net::Ipv4Addr::new(93, 184, 216, 34))),
        ));
        response.add_answer(Record::from_rdata(
            Name::from_ascii("unrelated.example.").unwrap(),
            10,
            RData::A(A::from(std::net::Ipv4Addr::new(198, 51, 100, 7))),
        ));

        let relative = Name::from_ascii("Example.COM").unwrap();
        let (addrs, ttl) =
            extract_addrs_and_ttl(&response, ResolvedHostnameFamily::Ipv4, &relative).unwrap();

        assert_eq!(
            addrs,
            vec![IpAddr::V4(std::net::Ipv4Addr::new(93, 184, 216, 34))]
        );
        assert_eq!(ttl, Duration::from_secs(30));
    }

    #[test]
    fn extract_addrs_and_ttl_follows_cname_chain() {
        let query = make_query("example.com.", RecordType::A);
        let mut response = make_response(&query);
        response.add_answer(Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            20,
            RData::CNAME(CNAME(Name::from_ascii("cdn.example.net.").unwrap())),
        ));
        response.add_answer(Record::from_rdata(
            Name::from_ascii("cdn.example.net.").unwrap(),
            40,
            RData::A(A::from(std::net::Ipv4Addr::new(203, 0, 113, 10))),
        ));
        response.add_answer(Record::from_rdata(
            Name::from_ascii("other.example.net.").unwrap(),
            1,
            RData::A(A::from(std::net::Ipv4Addr::new(203, 0, 113, 11))),
        ));

        let (addrs, ttl) = extract_addrs_and_ttl(
            &response,
            ResolvedHostnameFamily::Ipv4,
            query.queries[0].name(),
        )
        .unwrap();

        assert_eq!(
            addrs,
            vec![IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 10))]
        );
        assert_eq!(ttl, Duration::from_secs(20));
    }

    #[test]
    fn extract_addrs_and_ttl_ignores_error_responses() {
        let query = make_query("example.com.", RecordType::A);
        let mut response = make_response(&query);
        response.metadata.response_code = ResponseCode::NXDomain;
        response.add_answer(Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            30,
            RData::A(A::from(std::net::Ipv4Addr::new(93, 184, 216, 34))),
        ));

        assert!(
            extract_addrs_and_ttl(
                &response,
                ResolvedHostnameFamily::Ipv4,
                query.queries[0].name(),
            )
            .is_none()
        );
    }

    #[test]
    fn extract_addrs_and_ttl_preserves_literal_periods_in_dns_labels() {
        let query = make_query("example.com.", RecordType::A);
        let mut response = make_response(&query);
        let literal_dot = Name::from_labels([b"example".as_slice(), b"com."]).unwrap();
        let addr = Ipv4Addr::new(192, 0, 2, 1);
        response.add_answer(Record::from_rdata(
            literal_dot.clone(),
            30,
            RData::A(A::from(addr)),
        ));

        let ordinary = query.queries[0].name();
        assert!(extract_addrs_and_ttl(&response, ResolvedHostnameFamily::Ipv4, ordinary).is_none());
        let (addrs, _) =
            extract_addrs_and_ttl(&response, ResolvedHostnameFamily::Ipv4, &literal_dot).unwrap();
        assert_eq!(addrs, [IpAddr::V4(addr)]);
    }

    fn gateway_set() -> HashSet<IpAddr> {
        HashSet::from([
            IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        ])
    }

    #[test]
    fn decide_upstream_configured_when_dst_is_gateway_v4() {
        let gw = gateway_set();
        let shared = SharedState::new(4);
        let policy = NetworkPolicy::allow_all();
        let dst = Some(IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(
            decide_upstream(&gw, &policy, &shared, dst, Transport::Udp),
            UpstreamDecision::Configured
        );
    }

    #[test]
    fn platform_public_floor_denies_private_direct_resolver() {
        let gateways = gateway_set();
        let shared = SharedState::new(4);
        let tenant = NetworkPolicy::allow_all();
        let platform = NetworkPolicy::from_profiles([NetworkProfile::Public]);
        let dst = Some(IpAddr::V4("10.0.0.53".parse().unwrap()));

        assert_eq!(
            decide_upstream_with_platform(
                &gateways,
                &tenant,
                Some(&platform),
                &shared,
                dst,
                Transport::Udp,
            ),
            UpstreamDecision::PolicyDenied
        );
    }

    #[test]
    fn decide_upstream_configured_when_dst_is_gateway_v6() {
        let gw = gateway_set();
        let shared = SharedState::new(4);
        let policy = NetworkPolicy::allow_all();
        let dst = Some(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST));
        assert_eq!(
            decide_upstream(&gw, &policy, &shared, dst, Transport::Tcp),
            UpstreamDecision::Configured
        );
    }

    #[test]
    fn decide_upstream_configured_when_dst_unknown() {
        // smoltcp may fail to populate local_address; safe default is
        // to fall back to the configured upstream, never accidentally
        // forward to whoever the guest happens to be aiming at.
        let gw = gateway_set();
        let shared = SharedState::new(4);
        let policy = NetworkPolicy::allow_all();
        assert_eq!(
            decide_upstream(&gw, &policy, &shared, None, Transport::Udp),
            UpstreamDecision::Configured
        );
    }

    #[test]
    fn decide_upstream_direct_when_dst_external_and_policy_allows() {
        let gw = gateway_set();
        let shared = SharedState::new(4);
        let policy = NetworkPolicy::allow_all();
        let dst = Some(IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(
            decide_upstream(&gw, &policy, &shared, dst, Transport::Udp),
            UpstreamDecision::Direct(SocketAddr::from(([1, 1, 1, 1], 53)))
        );
    }

    #[test]
    fn decide_upstream_policy_denied_when_policy_denies_resolver() {
        // The public profile denies private addresses — guest aiming at
        // a private resolver should be routed to the denial path (a
        // synthesized NXDOMAIN) rather than silently hitting the configured
        // upstream instead.
        let gw = gateway_set();
        let shared = SharedState::new(4);
        let policy = NetworkPolicy::default();
        let dst = Some(IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 53)));
        assert_eq!(
            decide_upstream(&gw, &policy, &shared, dst, Transport::Udp),
            UpstreamDecision::PolicyDenied
        );
    }

    #[test]
    fn decide_upstream_policy_denied_when_policy_denies_all() {
        // none() denies everything; only queries to the gateway can
        // still reach the configured upstream. Direct queries are routed
        // to the denial path (synthesized NXDOMAIN).
        let gw = gateway_set();
        let shared = SharedState::new(4);
        let policy = NetworkPolicy::none();
        let dst = Some(IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(
            decide_upstream(&gw, &policy, &shared, dst, Transport::Tcp),
            UpstreamDecision::PolicyDenied
        );
        // But aiming at the gateway still works.
        let gw_dst = Some(IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(
            decide_upstream(&gw, &policy, &shared, gw_dst, Transport::Tcp),
            UpstreamDecision::Configured
        );
    }

    #[test]
    fn decide_upstream_uses_correct_transport_protocol() {
        // Build a policy that allows UDP but denies TCP to a specific
        // resolver — verifies the decision threads the transport
        // through to the policy evaluator.
        use crate::policy::{Action, Destination, Direction, Rule};
        let gw = gateway_set();
        let shared = SharedState::new(4);
        let dst_ip = std::net::Ipv4Addr::new(8, 8, 8, 8);
        let policy = NetworkPolicy {
            default_egress: Action::Allow,
            default_ingress: Action::Allow,
            rules: vec![Rule {
                direction: Direction::Egress,
                destination: Destination::Cidr("8.8.8.8/32".parse().unwrap()),
                protocols: vec![Protocol::Tcp],
                ports: vec![],
                action: Action::Deny,
            }],
        };
        let dst = Some(IpAddr::V4(dst_ip));
        assert_eq!(
            decide_upstream(&gw, &policy, &shared, dst, Transport::Udp),
            UpstreamDecision::Direct(SocketAddr::from(([8, 8, 8, 8], 53)))
        );
        assert_eq!(
            decide_upstream(&gw, &policy, &shared, dst, Transport::Tcp),
            UpstreamDecision::PolicyDenied
        );
    }

    #[test]
    fn decide_upstream_dot_configured_when_dst_is_gateway() {
        let gw = gateway_set();
        let shared = SharedState::new(4);
        let policy = NetworkPolicy::allow_all();
        let dst = Some(IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(
            decide_upstream(&gw, &policy, &shared, dst, Transport::Dot),
            UpstreamDecision::Configured
        );
    }

    #[test]
    fn decide_upstream_dot_direct_targets_port_853() {
        let gw = gateway_set();
        let shared = SharedState::new(4);
        let policy = NetworkPolicy::allow_all();
        let dst = Some(IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(
            decide_upstream(&gw, &policy, &shared, dst, Transport::Dot),
            UpstreamDecision::Direct(SocketAddr::from(([1, 1, 1, 1], 853))),
        );
    }

    #[test]
    fn decide_upstream_dot_policy_denied_when_policy_denies_853() {
        // A policy that denies TCP to 1.1.1.1 blocks DoT upstream
        // regardless of port, since DoT rides TCP.
        use crate::policy::{Action, Destination, Direction, Rule};
        let gw = gateway_set();
        let shared = SharedState::new(4);
        let policy = NetworkPolicy {
            default_egress: Action::Allow,
            default_ingress: Action::Allow,
            rules: vec![Rule {
                direction: Direction::Egress,
                destination: Destination::Cidr("1.1.1.1/32".parse().unwrap()),
                protocols: vec![Protocol::Tcp],
                ports: vec![],
                action: Action::Deny,
            }],
        };
        let dst = Some(IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(
            decide_upstream(&gw, &policy, &shared, dst, Transport::Dot),
            UpstreamDecision::PolicyDenied
        );
    }

    //----------------------------------------------------------------------------------------------
    // decide_dns_action
    //----------------------------------------------------------------------------------------------

    #[test]
    fn decide_dns_action_allows_under_default_allow() {
        let policy = NetworkPolicy::allow_all();
        assert_eq!(
            decide_dns_action(&policy, "example.com", Transport::Udp),
            Action::Allow
        );
    }

    #[test]
    fn decide_dns_action_denies_under_deny_by_default() {
        // Deny-by-default with no rule that grants the DNS transport must
        // deny the query — this is the regression the wider DNS-as-
        // egress evaluation was added for.
        let policy = NetworkPolicy::none();
        assert_eq!(
            decide_dns_action(&policy, "example.com", Transport::Udp),
            Action::Deny
        );
        assert_eq!(
            decide_dns_action(&policy, "example.com", Transport::Tcp),
            Action::Deny
        );
        assert_eq!(
            decide_dns_action(&policy, "example.com", Transport::Dot),
            Action::Deny
        );
    }

    #[test]
    fn decide_dns_action_any_rule_grants_dns_when_protocol_and_port_match() {
        // `Any udp/53` is the operator-friendly way to open DNS under a
        // deny-by-default policy. Same rule must NOT grant TCP DNS.
        use crate::policy::{Destination, Direction, PortRange, Rule};
        let policy = NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![Rule {
                direction: Direction::Egress,
                destination: Destination::Any,
                protocols: vec![Protocol::Udp],
                ports: vec![PortRange::single(53)],
                action: Action::Allow,
            }],
        };
        assert_eq!(
            decide_dns_action(&policy, "example.com", Transport::Udp),
            Action::Allow
        );
        assert_eq!(
            decide_dns_action(&policy, "example.com", Transport::Tcp),
            Action::Deny
        );
    }

    #[test]
    fn decide_dns_action_dot_uses_tcp_and_port_853() {
        // DoT rides TCP; an `Any tcp/853` rule must grant it, while a
        // narrower `Any tcp/53` rule must NOT.
        use crate::policy::{Destination, Direction, PortRange, Rule};
        let policy_853 = NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![Rule {
                direction: Direction::Egress,
                destination: Destination::Any,
                protocols: vec![Protocol::Tcp],
                ports: vec![PortRange::single(853)],
                action: Action::Allow,
            }],
        };
        assert_eq!(
            decide_dns_action(&policy_853, "example.com", Transport::Dot),
            Action::Allow
        );

        let policy_53 = NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![Rule {
                direction: Direction::Egress,
                destination: Destination::Any,
                protocols: vec![Protocol::Tcp],
                ports: vec![PortRange::single(53)],
                action: Action::Allow,
            }],
        };
        assert_eq!(
            decide_dns_action(&policy_53, "example.com", Transport::Dot),
            Action::Deny
        );
    }

    #[test]
    fn decide_dns_action_unparseable_name_takes_nameless_path() {
        // An empty label or otherwise invalid name fails DomainName
        // parsing; only Any rules can match. A domain-targeted allow
        // rule must NOT grant such queries.
        let policy = NetworkPolicy::allow_all()
            .deny_domain("evil.com")
            .expect("valid name");
        // "..something" has only empty labels after trim — DomainName
        // parsing rejects it; the nameless path falls through to the
        // default (allow_all → Allow).
        assert_eq!(
            decide_dns_action(&policy, "", Transport::Udp),
            Action::Allow
        );

        // Under deny-by-default, an unparseable name with no Any rule is
        // denied.
        let deny = NetworkPolicy::none();
        assert_eq!(decide_dns_action(&deny, "", Transport::Udp), Action::Deny);
    }

    #[test]
    fn decide_dns_action_domain_rule_denies_specific_name() {
        let policy = NetworkPolicy::allow_all()
            .deny_domain("evil.com")
            .expect("valid name");
        assert_eq!(
            decide_dns_action(&policy, "evil.com", Transport::Udp),
            Action::Deny
        );
        assert_eq!(
            decide_dns_action(&policy, "good.com", Transport::Udp),
            Action::Allow
        );
    }
}
