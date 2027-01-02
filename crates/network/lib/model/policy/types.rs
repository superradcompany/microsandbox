//! Policy types: rules, actions, destinations, and protocol matching.
//!
//! A [`NetworkPolicy`] is a single ordered rule list plus two direction-
//! specific default actions. Each rule carries its direction
//! ([`Direction`]) — `Egress`, `Ingress`, or `Both` — which determines
//! which evaluator considers it. Rule lookup is first-match-wins per
//! direction; if no rule of the right direction matches, the direction-
//! specific default applies.
//!
//! The `Rule::destination` field is direction-dependent in interpretation.
//! In an egress rule it matches the destination the guest is reaching;
//! in an ingress rule it matches the source (peer) of the incoming
//! connection. `Rule::ports` always refers to the guest-side port
//! (destination for egress, listening port for ingress) — ingress does
//! not filter by peer source port.
//!
//! [`Rule::protocols`] and [`Rule::ports`] are sets (Vecs); a rule
//! matches if the packet's protocol is in `protocols` or `protocols` is
//! empty (any-protocol), and likewise for ports. This compresses common
//! cases like "TCP-or-UDP on 80-or-443 to Public" into a single rule.

#[cfg(feature = "engine")]
use std::net::{IpAddr, SocketAddr};
#[cfg(feature = "engine")]
use std::time::Duration;

use ipnetwork::IpNetwork;
use serde::{Deserialize, Serialize};

#[cfg(feature = "engine")]
use crate::engine::dns::forwarder::{DnsForwarder, DnsForwarderHandle};
#[cfg(feature = "engine")]
use crate::netstack::shared::SharedState;

#[cfg(feature = "engine")]
use super::destination::{matches_cidr, matches_group};
use super::name::{DomainName, DomainNameError};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// How long a reconnect can wait for its DNS check.
#[cfg(feature = "engine")]
const REVALIDATION_TIMEOUT: Duration = Duration::from_secs(10);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Network policy: single ordered rule list plus per-direction default actions.
///
/// Rules carry a [`Direction`] field that determines which evaluator
/// considers them. Egress evaluation iterates rules where
/// `direction ∈ {Egress, Both}`; ingress evaluation iterates rules where
/// `direction ∈ {Ingress, Both}`. First-match-wins within a direction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkPolicy {
    /// Default action for egress traffic not matching any rule.
    /// `Deny` paired with an implicit allow-`Public` rule reproduces
    /// today's "public internet only" reachability.
    #[serde(default = "Action::deny")]
    pub default_egress: Action,

    /// Default action for ingress traffic not matching any rule. The
    /// per-field serde default is `Deny` so partially-specified JSON
    /// fails closed; profile policies built by [`NetworkPolicy::from_profiles`]
    /// flip this back to `Allow` explicitly.
    #[serde(default = "Action::deny")]
    pub default_ingress: Action,

    /// Ordered list of rules, evaluated first-match-wins per direction.
    #[serde(default)]
    pub rules: Vec<Rule>,
}

/// A composable high-level network access profile.
///
/// Profiles expand into ordinary first-match-wins policy rules. Every non-empty
/// profile set includes exactly one narrow DNS rule for the sandbox gateway;
/// the requested destination groups then follow in canonical order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkProfile {
    /// Public internet addresses.
    Public,

    /// Private/LAN address ranges (RFC 1918, RFC 4193 ULA, and CGN).
    Private,

    /// The sandbox host via its gateway addresses.
    Host,
}

/// Action to take on matched traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Allow the traffic.
    Allow,

    /// Silently drop.
    Deny,
}

/// A single network rule.
///
/// The `destination` field is direction-dependent: in an egress-direction
/// rule, `destination` is what the guest is reaching; in an ingress-
/// direction rule, `destination` is the source (peer) of the incoming
/// connection. `Both`-direction rules apply in either path with the
/// destination interpreted appropriately for each.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    /// Direction this rule applies to: outbound, inbound, or either.
    pub direction: Direction,

    /// Destination filter. Direction-dependent interpretation.
    pub destination: Destination,

    /// Protocol set (empty = any protocol). The rule matches if the
    /// packet's protocol is in this set.
    #[serde(default)]
    pub protocols: Vec<Protocol>,

    /// Port-range set (empty = any port). Always the guest-side port:
    /// destination port for egress, listening port for ingress.
    #[serde(default)]
    pub ports: Vec<PortRange>,

    /// Action to take.
    pub action: Action,
}

/// Direction a rule applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// Outbound: guest → destination. Evaluated by `evaluate_egress`.
    Egress,

    /// Inbound: peer → guest. Evaluated by `evaluate_ingress`.
    Ingress,

    /// Either direction. The rule is matched by both evaluators
    /// (egress and ingress).
    Any,
}

/// Traffic destination specification.
///
/// `Domain` and `DomainSuffix` values carry a validated [`DomainName`],
/// whose construction enforces the canonical form (lowercase ASCII,
/// leading/trailing dots stripped) once at parse time. Matching code
/// can then rely on byte equality against the DNS cache's own
/// canonical entries.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Destination {
    /// Match any destination.
    Any,

    /// IP address or CIDR block.
    Cidr(IpNetwork),

    /// Exact domain name. Matches only when a cached hostname for the
    /// destination IP equals this name.
    Domain(DomainName),

    /// Domain suffix. Matches the apex domain itself and any subdomain
    /// of it (e.g. suffix `example.com` matches `example.com` and
    /// `foo.example.com` but not `evilexample.com`).
    DomainSuffix(DomainName),

    /// Pre-defined destination group.
    Group(DestinationGroup),
}

/// Pre-defined destination groups.
///
/// Categories are disjoint with one exception: `Metadata` is a single IP
/// (`169.254.169.254`) that also falls inside the `LinkLocal` range.
/// Membership order in [`matches_group`](super::destination::matches_group)
/// gives `Metadata` precedence over `LinkLocal` for that IP. All other
/// categories are disjoint; [`Public`](Self::Public) is defined as the
/// complement of the other five.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DestinationGroup {
    /// Public internet — any address not in one of the other categories.
    Public,

    /// Loopback addresses (`127.0.0.0/8`, `::1`).
    Loopback,

    /// Private IP ranges (RFC 1918 + RFC 4193 ULA + CGN).
    Private,

    /// Link-local addresses (`169.254.0.0/16`, `fe80::/10`), excluding
    /// the metadata IP which is categorized as [`Metadata`](Self::Metadata).
    LinkLocal,

    /// Cloud metadata endpoints (`169.254.169.254`).
    Metadata,

    /// Multicast addresses (`224.0.0.0/4`, `ff00::/8`).
    Multicast,

    /// The sandbox host itself, reachable via the gateway IP and
    /// `host.microsandbox.internal`. Matches against the per-sandbox
    /// gateway IPs stored on [`SharedState`].
    Host,
}

/// Protocol filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    /// TCP.
    Tcp,

    /// UDP.
    Udp,

    /// ICMPv4.
    Icmpv4,

    /// ICMPv6.
    Icmpv6,
}

/// Port range for matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRange {
    /// Start port (inclusive).
    pub start: u16,

    /// End port (inclusive).
    pub end: u16,
}

/// Source of the hostname used to match `Domain` / `DomainSuffix`
/// rules during an egress evaluation.
#[derive(Debug, Clone, Copy)]
pub enum HostnameSource<'a> {
    /// Hostname the client sent in its TLS handshake, normalized for matching.
    Sni(&'a str),
    /// CONNECT authority resolved by the remote proxy. Its address is unknown.
    ProxyAuthority(&'a str),
    /// The client supplied no hostname; use only unexpired DNS answers.
    CacheOnly,
    /// DNS evidence retained by this flow and its optional inspected hostname.
    Established {
        /// Hostnames bound to the destination on admission.
        names: &'a [String],
        /// Hostname observed on this connection.
        sni: Option<&'a str>,
    },
    /// The connection has started, but the client has not sent a hostname yet.
    /// Domain rules may need to wait for the TLS handshake before deciding.
    Deferred,
}

impl HostnameSource<'_> {
    /// Short label for tracing tags (`"sni"`, `"cache"`, `"deferred"`).
    pub fn label(&self) -> &'static str {
        match self {
            HostnameSource::Sni(_) => "sni",
            HostnameSource::ProxyAuthority(_) => "proxy-authority",
            HostnameSource::CacheOnly => "cache",
            HostnameSource::Established { .. } => "established",
            HostnameSource::Deferred => "deferred",
        }
    }
}

/// Outcome of an egress evaluation. Like [`Action`] plus a deferred
/// state reachable only under [`HostnameSource::Deferred`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressEvaluation {
    /// Permit the connection.
    Allow,
    /// Refuse the connection.
    Deny,
    /// First match was a Domain / DomainSuffix rule and the SNI isn't
    /// known yet — accept the SYN and re-evaluate at first-flight.
    DeferUntilHostname,
}

/// Egress action and the basis of an allow, determined by the same rule walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(feature = "engine")]
pub(crate) struct EgressDecision {
    /// The first matching rule's action, or the egress default.
    pub(crate) action: Action,
    /// Whether a matching hostname rule granted the allow.
    pub(crate) allowed_by_hostname: bool,
}

/// Raw result of the egress rule walk, before the default is applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(feature = "engine")]
enum EgressWalk {
    /// A rule matched and decided.
    Matched(EgressDecision),
    /// A domain rule needs the hostname before it can decide.
    Defer,
    /// No rule matched; `default_egress` applies.
    Default,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl NetworkPolicy {
    /// No network access — deny everything in both directions.
    pub fn none() -> Self {
        Self {
            default_egress: Action::Deny,
            default_ingress: Action::Deny,
            rules: vec![],
        }
    }

    /// Unrestricted network access — allow everything in both directions.
    pub fn allow_all() -> Self {
        Self {
            default_egress: Action::Allow,
            default_ingress: Action::Allow,
            rules: vec![],
        }
    }

    /// Build a deny-by-default policy from composable profiles.
    ///
    /// Duplicate profiles are ignored and input order does not affect the
    /// resulting rule order. An empty profile set permits no egress and does
    /// not add DNS; ingress remains allowed to preserve published-port
    /// behavior.
    pub fn from_profiles<I>(profiles: I) -> Self
    where
        I: IntoIterator<Item = NetworkProfile>,
    {
        let mut public = false;
        let mut private = false;
        let mut host = false;

        for profile in profiles {
            match profile {
                NetworkProfile::Public => public = true,
                NetworkProfile::Private => private = true,
                NetworkProfile::Host => host = true,
            }
        }

        let mut rules =
            Vec::with_capacity(1 + usize::from(public) + usize::from(private) + usize::from(host));
        if public || private || host {
            rules.push(Rule::allow_dns());
        }
        for (enabled, group) in [
            (public, DestinationGroup::Public),
            (private, DestinationGroup::Private),
            (host, DestinationGroup::Host),
        ] {
            if enabled {
                rules.push(Rule::allow_egress(Destination::Group(group)));
            }
        }

        Self {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules,
        }
    }

    /// Evaluate an outbound connection against the rule list.
    ///
    /// Iterates rules in order, considering only rules where
    /// `direction ∈ {Egress, Any}`. Returns the action from the first
    /// matching rule, or `default_egress` if no rule matches.
    #[cfg(feature = "engine")]
    pub fn evaluate_egress(
        &self,
        dst: SocketAddr,
        protocol: Protocol,
        shared: &SharedState,
    ) -> Action {
        self.evaluate_cached_egress(dst, protocol, shared).action
    }

    /// Evaluate an outbound packet using cached DNS and record whether the
    /// winning rule allowed it by hostname.
    #[cfg(feature = "engine")]
    pub(crate) fn evaluate_cached_egress(
        &self,
        dst: SocketAddr,
        protocol: Protocol,
        shared: &SharedState,
    ) -> EgressDecision {
        match self.egress_walk_outcome(
            dst.ip(),
            Some(dst.port()),
            protocol,
            shared,
            HostnameSource::CacheOnly,
        ) {
            EgressWalk::Matched(decision) => decision,
            EgressWalk::Default => EgressDecision {
                action: self.default_egress,
                allowed_by_hostname: false,
            },
            EgressWalk::Defer => unreachable!("cache-only egress evaluation cannot defer"),
        }
    }

    /// Evaluate an outbound ICMP packet against the rule list. Like
    /// [`Self::evaluate_egress`] but skips rules with a port filter
    /// (ICMP has no ports).
    #[cfg(feature = "engine")]
    pub fn evaluate_egress_ip(
        &self,
        dst: IpAddr,
        protocol: Protocol,
        shared: &SharedState,
    ) -> Action {
        self.egress_walk(dst, None, protocol, shared, HostnameSource::CacheOnly)
            .into()
    }

    /// Evaluate only explicit, address-only egress rules and ignore the
    /// policy default. DNS rebinding protection uses this distinction so an
    /// explicit private profile can admit internal answers without making an
    /// `allow_all` default disable rebinding protection implicitly.
    #[cfg(feature = "engine")]
    pub(crate) fn evaluate_explicit_egress_ip(
        &self,
        addr: IpAddr,
        protocol: Protocol,
        shared: &SharedState,
    ) -> Option<Action> {
        for rule in &self.rules {
            if !matches!(rule.direction, Direction::Egress | Direction::Any)
                || !matches!(
                    rule.destination,
                    Destination::Cidr(_) | Destination::Group(_)
                )
                || !rule.ports.is_empty()
                || (!rule.protocols.is_empty() && !rule.protocols.contains(&protocol))
            {
                continue;
            }
            if matches_destination(&rule.destination, addr, shared) {
                return Some(rule.action);
            }
        }
        None
    }

    /// Evaluate an outbound connection with an explicit
    /// [`HostnameSource`] for `Domain` / `DomainSuffix` matching.
    /// Walk order and protocol/port filtering are identical across
    /// sources — only the Domain match predicate varies.
    #[cfg(feature = "engine")]
    pub fn evaluate_egress_with_source(
        &self,
        dst: SocketAddr,
        protocol: Protocol,
        shared: &SharedState,
        source: HostnameSource<'_>,
    ) -> EgressEvaluation {
        self.egress_walk(dst.ip(), Some(dst.port()), protocol, shared, source)
    }

    /// Return true when the first matching egress rule is an allow
    /// `Domain` / `DomainSuffix` rule for the supplied hostname source.
    #[cfg(feature = "engine")]
    pub fn allows_egress_via_hostname(
        &self,
        dst: SocketAddr,
        protocol: Protocol,
        shared: &SharedState,
        source: HostnameSource<'_>,
    ) -> bool {
        for rule in &self.rules {
            if !matches!(rule.direction, Direction::Egress | Direction::Any) {
                continue;
            }
            if !rule.protocols.is_empty() && !rule.protocols.contains(&protocol) {
                continue;
            }
            if !rule.ports.is_empty() && !rule.ports.iter().any(|range| range.contains(dst.port()))
            {
                continue;
            }
            match matches_egress_destination_with_source(
                &rule.destination,
                rule.action,
                dst.ip(),
                shared,
                source,
            ) {
                DestinationMatch::Match => {
                    return rule.action.is_allow() && is_hostname_destination(&rule.destination);
                }
                DestinationMatch::Defer | DestinationMatch::NoMatch => continue,
            }
        }

        false
    }

    /// Whether a TCP SYN to `dst` is denied only because no rule matched
    /// and `default_egress` is `Deny` — i.e. "not on the allow list" — as
    /// opposed to an explicit deny rule (CIDR, group, or domain block).
    ///
    /// The gateway uses this to decide whether a denied HTTP/HTTPS flow
    /// may be accepted just far enough to answer `403 Forbidden`.
    #[cfg(feature = "engine")]
    pub fn egress_denied_by_default(
        &self,
        dst: SocketAddr,
        protocol: Protocol,
        shared: &SharedState,
        source: HostnameSource<'_>,
    ) -> bool {
        self.default_egress.is_deny()
            && matches!(
                self.egress_walk_outcome(dst.ip(), Some(dst.port()), protocol, shared, source),
                EgressWalk::Default
            )
    }

    /// Shared rule walk for the egress public methods. `port = None`
    /// is the ICMP path; rules with a port filter are skipped there.
    #[cfg(feature = "engine")]
    fn egress_walk(
        &self,
        addr: IpAddr,
        port: Option<u16>,
        protocol: Protocol,
        shared: &SharedState,
        source: HostnameSource<'_>,
    ) -> EgressEvaluation {
        match self.egress_walk_outcome(addr, port, protocol, shared, source) {
            EgressWalk::Matched(decision) => decision.action.into(),
            EgressWalk::Defer => EgressEvaluation::DeferUntilHostname,
            EgressWalk::Default => self.default_egress.into(),
        }
    }

    /// The rule walk itself, keeping "a rule decided" distinct from "fell
    /// through to the default".
    #[cfg(feature = "engine")]
    fn egress_walk_outcome(
        &self,
        addr: IpAddr,
        port: Option<u16>,
        protocol: Protocol,
        shared: &SharedState,
        source: HostnameSource<'_>,
    ) -> EgressWalk {
        for (idx, rule) in self.rules.iter().enumerate() {
            if !matches!(rule.direction, Direction::Egress | Direction::Any) {
                continue;
            }
            if !rule.protocols.is_empty() && !rule.protocols.contains(&protocol) {
                continue;
            }
            if !rule.ports.is_empty() {
                let Some(p) = port else {
                    continue;
                };
                if !rule.ports.iter().any(|range| range.contains(p)) {
                    continue;
                }
            }
            match matches_egress_destination_with_source(
                &rule.destination,
                rule.action,
                addr,
                shared,
                source,
            ) {
                DestinationMatch::Match => {
                    return EgressWalk::Matched(EgressDecision {
                        action: rule.action,
                        allowed_by_hostname: rule.action.is_allow()
                            && is_hostname_destination(&rule.destination),
                    });
                }
                DestinationMatch::Defer => {
                    if rule.action.is_allow()
                        && !matches!(
                            matches_egress_destination_with_source(
                                &rule.destination,
                                rule.action,
                                addr,
                                shared,
                                HostnameSource::CacheOnly,
                            ),
                            DestinationMatch::Match
                        )
                        && self.deferred_tail_allows_without_hostname(
                            idx + 1,
                            addr,
                            port,
                            protocol,
                            shared,
                        )
                    {
                        // An unrelated domain allow must not delay a flow
                        // already allowed by its address or the policy default.
                        continue;
                    }
                    if rule.action.is_deny()
                        && !self.deferred_tail_can_allow(idx + 1, addr, port, protocol, shared)
                    {
                        return EgressWalk::Matched(EgressDecision {
                            action: Action::Deny,
                            allowed_by_hostname: false,
                        });
                    }
                    return EgressWalk::Defer;
                }
                DestinationMatch::NoMatch => continue,
            }
        }
        EgressWalk::Default
    }

    /// Return whether the rules after a deferred deny-domain rule could
    /// still allow this flow. If not, SYN-time evaluation can deny
    /// immediately instead of deferring only to rediscover the default
    /// deny path after first flight.
    #[cfg(feature = "engine")]
    fn deferred_tail_can_allow(
        &self,
        start: usize,
        addr: IpAddr,
        port: Option<u16>,
        protocol: Protocol,
        shared: &SharedState,
    ) -> bool {
        for rule in self.rules.iter().skip(start) {
            if !matches!(rule.direction, Direction::Egress | Direction::Any) {
                continue;
            }
            if !rule.protocols.is_empty() && !rule.protocols.contains(&protocol) {
                continue;
            }
            if !rule.ports.is_empty() {
                let Some(p) = port else {
                    continue;
                };
                if !rule.ports.iter().any(|range| range.contains(p)) {
                    continue;
                }
            }

            match matches_egress_destination_with_source(
                &rule.destination,
                rule.action,
                addr,
                shared,
                HostnameSource::Deferred,
            ) {
                DestinationMatch::Match => return rule.action.is_allow(),
                DestinationMatch::Defer if rule.action.is_allow() => return true,
                DestinationMatch::Defer | DestinationMatch::NoMatch => continue,
            }
        }

        self.default_egress.is_allow()
    }

    /// Check whether later rules allow this address without needing a hostname.
    /// A domain deny still needs SNI, so it prevents this shortcut.
    #[cfg(feature = "engine")]
    fn deferred_tail_allows_without_hostname(
        &self,
        start: usize,
        addr: IpAddr,
        port: Option<u16>,
        protocol: Protocol,
        shared: &SharedState,
    ) -> bool {
        for rule in self.rules.iter().skip(start) {
            if !matches!(rule.direction, Direction::Egress | Direction::Any) {
                continue;
            }
            if !rule.protocols.is_empty() && !rule.protocols.contains(&protocol) {
                continue;
            }
            if !rule.ports.is_empty() {
                let Some(p) = port else {
                    continue;
                };
                if !rule.ports.iter().any(|range| range.contains(p)) {
                    continue;
                }
            }

            match matches_egress_destination_with_source(
                &rule.destination,
                rule.action,
                addr,
                shared,
                HostnameSource::Deferred,
            ) {
                DestinationMatch::Match => return rule.action.is_allow(),
                DestinationMatch::Defer if rule.action.is_deny() => return false,
                DestinationMatch::Defer | DestinationMatch::NoMatch => continue,
            }
        }

        self.default_egress.is_allow()
    }

    /// Evaluate an inbound connection against the rule list.
    ///
    /// Iterates rules in order, considering only rules where
    /// `direction ∈ {Ingress, Any}`. `peer` is the source of the
    /// incoming connection (peer IP and source port — only the IP is
    /// matched). `guest_port` is the guest-side listening port; rules'
    /// `ports` filter is matched against `guest_port`, not the peer's
    /// port.
    #[cfg(feature = "engine")]
    pub fn evaluate_ingress(
        &self,
        peer: SocketAddr,
        guest_port: u16,
        protocol: Protocol,
        shared: &SharedState,
    ) -> Action {
        self.evaluate_ingress_flow(peer, guest_port, protocol, shared, &[])
    }

    /// Recheck a published flow with the names verified when its peer was admitted.
    #[cfg(feature = "engine")]
    pub(crate) fn evaluate_ingress_flow(
        &self,
        peer: SocketAddr,
        guest_port: u16,
        protocol: Protocol,
        shared: &SharedState,
        names: &[String],
    ) -> Action {
        for rule in &self.rules {
            if !matches!(rule.direction, Direction::Ingress | Direction::Any) {
                continue;
            }
            if !rule_matches(rule, peer.ip(), Some(guest_port), protocol, shared, names) {
                continue;
            }
            return rule.action;
        }
        self.default_ingress
    }

    /// Check whether the guest may open this TCP connection.
    ///
    /// An app may keep using an IP after its DNS answer expires. If the client
    /// sends an allowed hostname in SNI, look it up again and check the rules
    /// with the fresh answer. Without SNI, only unexpired DNS answers can help.
    ///
    /// Capture the winning rule together with the decision, including after DNS
    /// revalidation. A second lookup could see an expired or replaced DNS pin.
    #[cfg(all(feature = "engine", test))]
    pub(crate) async fn evaluate_tcp_egress(
        &self,
        dst: SocketAddr,
        shared: &SharedState,
        source: HostnameSource<'_>,
        forwarder: &DnsForwarderHandle,
    ) -> (EgressEvaluation, bool) {
        let (evaluation, allowed_by_hostname, _) = self
            .evaluate_tcp_egress_revalidating(dst, shared, source, forwarder)
            .await;
        (evaluation, allowed_by_hostname)
    }

    /// Evaluate TCP egress and also report whether an expired DNS binding was
    /// freshly revalidated for the connection's SNI hostname.
    #[cfg(feature = "engine")]
    pub(crate) async fn evaluate_tcp_egress_revalidating(
        &self,
        dst: SocketAddr,
        shared: &SharedState,
        source: HostnameSource<'_>,
        forwarder: &DnsForwarderHandle,
    ) -> (EgressEvaluation, bool, bool) {
        let evaluate = || match self.egress_walk_outcome(
            dst.ip(),
            Some(dst.port()),
            Protocol::Tcp,
            shared,
            source,
        ) {
            EgressWalk::Matched(decision) => (decision.action.into(), decision.allowed_by_hostname),
            EgressWalk::Defer => (EgressEvaluation::DeferUntilHostname, false),
            EgressWalk::Default => (self.default_egress.into(), false),
        };
        let evaluation = evaluate();
        if matches!(evaluation.0, EgressEvaluation::Allow) {
            return (evaluation.0, evaluation.1, false);
        }

        let hostname = match source {
            HostnameSource::Sni(hostname)
            | HostnameSource::Established {
                sni: Some(hostname),
                ..
            } => hostname,
            _ => return (evaluation.0, evaluation.1, false),
        };

        if !self.hostname_may_authorize_tcp(dst.port(), hostname)
            || matches!(
                self.evaluate_egress_with_source(
                    dst,
                    Protocol::Tcp,
                    shared,
                    HostnameSource::Deferred,
                ),
                EgressEvaluation::Deny
            )
        {
            return (evaluation.0, evaluation.1, false);
        }

        let revalidate = async {
            let Some(forwarder) = DnsForwarder::wait(forwarder.clone()).await else {
                let eval = evaluate();
                return (eval.0, eval.1, false);
            };
            if !forwarder.revalidate_hostname(hostname, dst.ip()).await {
                return (EgressEvaluation::Deny, false, false);
            }
            let eval = evaluate();
            let revalidated = matches!(eval.0, EgressEvaluation::Allow);
            (eval.0, eval.1, revalidated)
        };

        tokio::time::timeout(REVALIDATION_TIMEOUT, revalidate)
            .await
            .unwrap_or((EgressEvaluation::Deny, false, false))
    }

    /// Check whether a TCP allow rule covers this hostname.
    ///
    /// Avoid DNS lookups for names that cannot be allowed. A match here does
    /// not grant access; the full rule list is checked after the lookup.
    #[cfg(feature = "engine")]
    fn hostname_may_authorize_tcp(&self, port: u16, hostname: &str) -> bool {
        self.rules.iter().any(|rule| {
            if !rule.action.is_allow()
                || !matches!(rule.direction, Direction::Egress | Direction::Any)
                || (!rule.protocols.is_empty() && !rule.protocols.contains(&Protocol::Tcp))
                || (!rule.ports.is_empty() && !rule.ports.iter().any(|range| range.contains(port)))
            {
                return false;
            }
            let matches = |name: &str| match &rule.destination {
                Destination::Domain(domain) => name == domain.as_str(),
                Destination::DomainSuffix(suffix) => matches_suffix(name, suffix.as_str()),
                _ => false,
            };
            matches(hostname)
        })
    }

    /// True if any rule references a `Domain` or `DomainSuffix`
    /// destination. The TCP proxy uses this to skip its SNI peek when
    /// no rule could possibly need a hostname for evaluation.
    pub fn has_domain_rules(&self) -> bool {
        self.rules.iter().any(|r| {
            matches!(
                r.destination,
                Destination::Domain(_) | Destination::DomainSuffix(_)
            )
        })
    }

    /// Evaluate a DNS query name against egress policy.
    ///
    /// DNS queries do not have a resolved destination IP yet, so
    /// IP-based destinations (`Cidr`, most `Group` variants) cannot
    /// match here. `Group::Host` is the one exception: it names the
    /// gateway forwarder the query is actually delivered to, so a
    /// `Group::Host` rule is honored for DNS subject to its
    /// protocol/port filter. Name-based destinations
    /// (`Domain` / `DomainSuffix`) match the query name directly,
    /// ignoring protocol and port filters that apply to the later
    /// connection. `Any` rules still match the DNS transport's
    /// protocol and port. If no rule matches, `default_egress`
    /// applies.
    pub fn evaluate_dns_query(&self, name: &DomainName, protocol: Protocol, port: u16) -> Action {
        self.evaluate_dns_query_inner(Some(name), protocol, port)
    }

    /// Evaluate a DNS query whose name cannot be represented as a
    /// [`DomainName`]. Only `Any` rules can match; otherwise the egress
    /// default applies.
    pub fn evaluate_dns_query_without_name(&self, protocol: Protocol, port: u16) -> Action {
        self.evaluate_dns_query_inner(None, protocol, port)
    }

    fn evaluate_dns_query_inner(
        &self,
        name: Option<&DomainName>,
        protocol: Protocol,
        port: u16,
    ) -> Action {
        for rule in &self.rules {
            if !matches!(rule.direction, Direction::Egress | Direction::Any) {
                continue;
            }
            let matched = match &rule.destination {
                Destination::Any => rule_matches_protocol_and_port(rule, protocol, port),
                Destination::Group(DestinationGroup::Host) => {
                    rule_matches_protocol_and_port(rule, protocol, port)
                }
                Destination::Domain(d) => name == Some(d),
                Destination::DomainSuffix(s) => {
                    name.is_some_and(|name| matches_suffix(name.as_str(), s.as_str()))
                }
                _ => false,
            };
            if matched {
                return rule.action;
            }
        }
        self.default_egress
    }

    /// Single-name sugar over [`Self::deny_domains`].
    pub fn deny_domain<S: AsRef<str>>(self, name: S) -> Result<Self, DomainNameError> {
        self.deny_domains([name])
    }

    /// Single-name sugar over [`Self::allow_domains`].
    pub fn allow_domain<S: AsRef<str>>(self, name: S) -> Result<Self, DomainNameError> {
        self.allow_domains([name])
    }

    /// Single-suffix sugar over [`Self::deny_domain_suffixes`].
    pub fn deny_domain_suffix<S: AsRef<str>>(self, suffix: S) -> Result<Self, DomainNameError> {
        self.deny_domain_suffixes([suffix])
    }

    /// Single-suffix sugar over [`Self::allow_domain_suffixes`].
    pub fn allow_domain_suffix<S: AsRef<str>>(self, suffix: S) -> Result<Self, DomainNameError> {
        self.allow_domain_suffixes([suffix])
    }

    /// Prepend `deny Domain(name)` egress rules. Prepending lets the
    /// deny outrank catch-all allows like `allow Public`.
    pub fn deny_domains<I, S>(self, names: I) -> Result<Self, DomainNameError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.prepend_egress_rules(names, |d| Rule::deny_egress(Destination::Domain(d)))
    }

    /// Prepend `allow Domain(name)` egress rules.
    pub fn allow_domains<I, S>(self, names: I) -> Result<Self, DomainNameError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.prepend_egress_rules(names, |d| Rule::allow_egress(Destination::Domain(d)))
    }

    /// Prepend `deny DomainSuffix(suffix)` egress rules. Suffixes
    /// match the apex and any subdomain (label-aligned).
    pub fn deny_domain_suffixes<I, S>(self, suffixes: I) -> Result<Self, DomainNameError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.prepend_egress_rules(suffixes, |d| {
            Rule::deny_egress(Destination::DomainSuffix(d))
        })
    }

    /// Prepend `allow DomainSuffix(suffix)` egress rules.
    pub fn allow_domain_suffixes<I, S>(self, suffixes: I) -> Result<Self, DomainNameError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.prepend_egress_rules(suffixes, |d| {
            Rule::allow_egress(Destination::DomainSuffix(d))
        })
    }

    fn prepend_egress_rules<I, S, F>(
        mut self,
        names: I,
        mk_rule: F,
    ) -> Result<Self, DomainNameError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
        F: Fn(DomainName) -> Rule,
    {
        let mut new_rules = Vec::new();
        for name in names {
            let domain: DomainName = name.as_ref().parse()?;
            new_rules.push(mk_rule(domain));
        }
        new_rules.extend(std::mem::take(&mut self.rules));
        self.rules = new_rules;
        Ok(self)
    }
}

impl Action {
    /// Returns `true` if this action allows the traffic.
    pub fn is_allow(self) -> bool {
        matches!(self, Action::Allow)
    }

    /// Returns `true` if this action denies the traffic.
    pub fn is_deny(self) -> bool {
        matches!(self, Action::Deny)
    }

    /// Helper for `#[serde(default)]` — returns [`Action::Allow`].
    pub fn allow() -> Self {
        Action::Allow
    }

    /// Helper for `#[serde(default)]` — returns [`Action::Deny`].
    pub fn deny() -> Self {
        Action::Deny
    }
}

impl From<Action> for EgressEvaluation {
    fn from(action: Action) -> Self {
        match action {
            Action::Allow => EgressEvaluation::Allow,
            Action::Deny => EgressEvaluation::Deny,
        }
    }
}

impl From<EgressEvaluation> for Action {
    /// `DeferUntilHostname` is unreachable here (only the SYN handler
    /// asks for deferral, and it doesn't request an `Action`). Debug
    /// builds panic; release falls back to `Deny`.
    fn from(eval: EgressEvaluation) -> Self {
        match eval {
            EgressEvaluation::Allow => Action::Allow,
            EgressEvaluation::Deny => Action::Deny,
            EgressEvaluation::DeferUntilHostname => {
                debug_assert!(
                    false,
                    "EgressEvaluation::DeferUntilHostname leaked through a CacheOnly/Sni evaluator"
                );
                Action::Deny
            }
        }
    }
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self::from_profiles([NetworkProfile::Public])
    }
}

impl Rule {
    /// Convenience: allow rule for egress, any protocol, any port.
    pub fn allow_egress(destination: Destination) -> Self {
        Self::new(Direction::Egress, destination, Action::Allow)
    }

    /// Convenience: deny rule for egress, any protocol, any port.
    pub fn deny_egress(destination: Destination) -> Self {
        Self::new(Direction::Egress, destination, Action::Deny)
    }

    /// Convenience: allow rule for ingress, any protocol, any port.
    pub fn allow_ingress(destination: Destination) -> Self {
        Self::new(Direction::Ingress, destination, Action::Allow)
    }

    /// Convenience: deny rule for ingress, any protocol, any port.
    pub fn deny_ingress(destination: Destination) -> Self {
        Self::new(Direction::Ingress, destination, Action::Deny)
    }

    /// Convenience: allow rule for either direction, any protocol, any port.
    pub fn allow_any(destination: Destination) -> Self {
        Self::new(Direction::Any, destination, Action::Allow)
    }

    /// Convenience: deny rule for either direction, any protocol, any port.
    pub fn deny_any(destination: Destination) -> Self {
        Self::new(Direction::Any, destination, Action::Deny)
    }

    fn new(direction: Direction, destination: Destination, action: Action) -> Self {
        Self {
            direction,
            destination,
            protocols: Vec::new(),
            ports: Vec::new(),
            action,
        }
    }

    /// Allow plain DNS (UDP/53 and TCP/53) to the sandbox gateway, i.e.
    /// the in-process DNS forwarder.
    ///
    /// Building block for deny-by-default policies: under the
    /// DNS-as-egress evaluation rules, generic IP-based destinations
    /// (`Cidr` / non-`Host` `Group`) cannot match a query because the
    /// name has no resolved IP yet, so a policy of
    /// `default_egress = Deny` with only those rules refuses every DNS
    /// query. `Group::Host` is the one IP-based destination that *is*
    /// honored at DNS-decision time, since it names the gateway
    /// forwarder the query is delivered to.
    ///
    /// At connection-time this rule stays narrow: it only matches the
    /// gateway IPs, not arbitrary private resolvers a guest might aim
    /// at directly.
    ///
    /// DoT (TCP/853) is not included; if you need it, add an explicit
    /// `Group::Host tcp/853` allow rule (and pair it with TLS
    /// interception).
    pub fn allow_dns() -> Self {
        Self {
            direction: Direction::Egress,
            destination: Destination::Group(DestinationGroup::Host),
            protocols: vec![Protocol::Udp, Protocol::Tcp],
            ports: vec![PortRange::single(53)],
            action: Action::Allow,
        }
    }

    /// Deny plain DNS (UDP/53 and TCP/53) to the sandbox gateway.
    ///
    /// This is the deny counterpart to [`Self::allow_dns`] and is useful as
    /// an override placed before profile-generated rules.
    pub fn deny_dns() -> Self {
        Self {
            action: Action::Deny,
            ..Self::allow_dns()
        }
    }
}

impl PortRange {
    /// Match a single port.
    pub fn single(port: u16) -> Self {
        Self {
            start: port,
            end: port,
        }
    }

    /// Match a range of ports (inclusive).
    pub fn range(start: u16, end: u16) -> Self {
        Self { start, end }
    }

    /// Returns `true` if the port falls within this range.
    pub fn contains(&self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl From<Rule> for microsandbox_types::Rule {
    fn from(rule: Rule) -> Self {
        Self {
            direction: match rule.direction {
                Direction::Egress => microsandbox_types::Direction::Egress,
                Direction::Ingress => microsandbox_types::Direction::Ingress,
                Direction::Any => microsandbox_types::Direction::Any,
            },
            destination: match rule.destination {
                Destination::Any => microsandbox_types::Destination::Any,
                Destination::Cidr(value) => microsandbox_types::Destination::Cidr(value),
                Destination::Domain(value) => {
                    microsandbox_types::Destination::Domain(value.to_string())
                }
                Destination::DomainSuffix(value) => {
                    microsandbox_types::Destination::DomainSuffix(value.to_string())
                }
                Destination::Group(value) => microsandbox_types::Destination::Group(match value {
                    DestinationGroup::Public => microsandbox_types::DestinationGroup::Public,
                    DestinationGroup::Loopback => microsandbox_types::DestinationGroup::Loopback,
                    DestinationGroup::Private => microsandbox_types::DestinationGroup::Private,
                    DestinationGroup::LinkLocal => microsandbox_types::DestinationGroup::LinkLocal,
                    DestinationGroup::Metadata => microsandbox_types::DestinationGroup::Metadata,
                    DestinationGroup::Multicast => microsandbox_types::DestinationGroup::Multicast,
                    DestinationGroup::Host => microsandbox_types::DestinationGroup::Host,
                }),
            },
            protocols: rule
                .protocols
                .into_iter()
                .map(|value| match value {
                    Protocol::Tcp => microsandbox_types::Protocol::Tcp,
                    Protocol::Udp => microsandbox_types::Protocol::Udp,
                    Protocol::Icmpv4 => microsandbox_types::Protocol::Icmpv4,
                    Protocol::Icmpv6 => microsandbox_types::Protocol::Icmpv6,
                })
                .collect(),
            ports: rule
                .ports
                .into_iter()
                .map(|value| microsandbox_types::PortRange {
                    start: value.start,
                    end: value.end,
                })
                .collect(),
            action: match rule.action {
                Action::Allow => microsandbox_types::Action::Allow,
                Action::Deny => microsandbox_types::Action::Deny,
            },
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn rule_matches_protocol_and_port(rule: &Rule, protocol: Protocol, port: u16) -> bool {
    if !rule.protocols.is_empty() && !rule.protocols.contains(&protocol) {
        return false;
    }
    if !rule.ports.is_empty() && !rule.ports.iter().any(|range| range.contains(port)) {
        return false;
    }
    true
}

#[cfg(feature = "engine")]
fn is_hostname_destination(dest: &Destination) -> bool {
    matches!(dest, Destination::Domain(_) | Destination::DomainSuffix(_))
}

/// Internal helper: does this rule match a flow's address/port/protocol?
///
/// The direction filter is applied by the caller (`evaluate_egress` /
/// `evaluate_ingress`). This function checks only protocol set, port
/// set, and destination match.
#[cfg(feature = "engine")]
fn rule_matches(
    rule: &Rule,
    addr: IpAddr,
    port: Option<u16>,
    protocol: Protocol,
    shared: &SharedState,
    names: &[String],
) -> bool {
    if !rule.protocols.is_empty() && !rule.protocols.contains(&protocol) {
        return false;
    }
    if !rule.ports.is_empty() {
        let Some(p) = port else {
            // Caller doesn't have a port (ICMP path). Skip rules that
            // require a port match.
            return false;
        };
        if !rule.ports.iter().any(|range| range.contains(p)) {
            return false;
        }
    }
    matches!(
        matches_egress_destination_with_source(
            &rule.destination,
            rule.action,
            addr,
            shared,
            HostnameSource::Established { names, sni: None }
        ),
        DestinationMatch::Match
    )
}

/// Internal three-state result for [`matches_egress_destination_with_source`].
/// `Defer` is reachable only when the source is
/// [`HostnameSource::Deferred`] and the destination is `Domain` or
/// `DomainSuffix`.
#[cfg(feature = "engine")]
enum DestinationMatch {
    Match,
    NoMatch,
    Defer,
}

#[cfg(feature = "engine")]
impl From<bool> for DestinationMatch {
    fn from(matched: bool) -> Self {
        if matched {
            DestinationMatch::Match
        } else {
            DestinationMatch::NoMatch
        }
    }
}

/// Check whether this connection matches a rule's destination.
///
/// IP rules use the address alone. Domain rules also use the client's hostname:
///
/// - With SNI, an allow needs both a matching name and an unexpired DNS answer
///   tying it to `addr`. A deny needs only the name, so choosing an IP directly
///   cannot bypass a blocked domain. Claiming an allowed name cannot grant
///   access to an unrelated IP.
/// - Without SNI, use only unexpired DNS answers for the address.
/// - Before the client sends its hostname, leave the domain decision pending.
///   This lets the proxy read SNI and refresh DNS before opening a host socket.
#[cfg(feature = "engine")]
fn matches_egress_destination_with_source(
    dest: &Destination,
    action: Action,
    addr: IpAddr,
    shared: &SharedState,
    source: HostnameSource<'_>,
) -> DestinationMatch {
    match dest {
        Destination::Any => DestinationMatch::Match,
        // A remote resolver supplies the address. An IP allow cannot prove
        // this target is permitted, and a possible IP deny must be honored.
        Destination::Cidr(_) | Destination::Group(_)
            if matches!(source, HostnameSource::ProxyAuthority(_)) =>
        {
            action.is_deny().into()
        }
        Destination::Cidr(network) => matches_cidr(network, addr, shared).into(),
        Destination::Group(group) => matches_group(*group, addr, shared).into(),
        Destination::Domain(domain) => {
            domain_match(source, action, addr, shared, |name| name == domain.as_str())
        }
        Destination::DomainSuffix(suffix) => domain_match(source, action, addr, shared, |name| {
            matches_suffix(name, suffix.as_str())
        }),
    }
}

#[cfg(feature = "engine")]
fn domain_match(
    source: HostnameSource<'_>,
    action: Action,
    addr: IpAddr,
    shared: &SharedState,
    matches: impl Fn(&str) -> bool,
) -> DestinationMatch {
    match source {
        HostnameSource::ProxyAuthority(host) => matches(host).into(),
        HostnameSource::Deferred => DestinationMatch::Defer,
        HostnameSource::CacheOnly => shared.any_resolved_hostname(addr, matches).into(),
        HostnameSource::Sni(name) => (matches(name)
            && (action.is_deny() || shared.any_resolved_hostname(addr, matches)))
        .into(),
        HostnameSource::Established { names, sni } => {
            if let Some(name) = sni {
                if !matches(name) {
                    return false.into();
                }
                if action.is_deny() {
                    return true.into();
                }
            }
            (names.iter().any(|name| matches(name)) || shared.any_resolved_hostname(addr, matches))
                .into()
        }
    }
}

/// Cache-only destination match used by the ingress evaluator. Ingress
/// has no SNI concept, so the action-specific egress SNI behavior is
/// irrelevant here.
#[cfg(feature = "engine")]
fn matches_destination(dest: &Destination, addr: IpAddr, shared: &SharedState) -> bool {
    matches!(
        matches_egress_destination_with_source(
            dest,
            Action::Allow,
            addr,
            shared,
            HostnameSource::CacheOnly,
        ),
        DestinationMatch::Match,
    )
}

/// Label-aware suffix match on pre-canonicalized strings.
///
/// `hostname` is the lowercased-no-trailing-dot form the DNS cache
/// stores; `suffix` is a [`DomainName`]'s inner string, which shares
/// the same canonical form. Matches either the apex domain itself or
/// any subdomain (label-aligned, so `evilexample.com` does not match
/// suffix `example.com`). A plain `==` would miss the apex-vs-subdomain
/// asymmetry, which is why this helper still exists.
fn matches_suffix(hostname: &str, suffix: &str) -> bool {
    if hostname == suffix {
        return true;
    }
    // `strip_suffix` only splits on a char boundary. Indexing by
    // `hostname.len() - suffix.len()` would panic on a hostname with a
    // multi-byte char straddling that offset, and the SNI is guest input.
    // The prefix must hold at least one label byte before its dot, so a
    // leading-dot hostname (`.example.com`) does not match.
    hostname
        .strip_suffix(suffix)
        .is_some_and(|prefix| prefix.len() > 1 && prefix.ends_with('.'))
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(all(test, feature = "engine"))]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    use super::*;
    use crate::netstack::shared::ResolvedHostnameFamily;

    const PYPI_V4: &str = "151.101.0.223";
    const FILES_V4: &str = "151.101.64.223";
    const CLOUDFLARE_V6: &str = "2606:4700:4700::1111";

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn sock(ip_str: &str, port: u16) -> SocketAddr {
        SocketAddr::new(ip(ip_str), port)
    }

    /// Insert a resolved hostname into the cache.
    fn cache(shared: &SharedState, host: &str, family: ResolvedHostnameFamily, ip_str: &str) {
        shared.cache_resolved_hostname(host, family, [ip(ip_str)], Duration::from_secs(60));
    }

    /// Build a shared state that has one IPv4 resolved hostname cached.
    fn shared_with_host(host: &str, ip_str: &str) -> SharedState {
        let shared = SharedState::new(4);
        cache(&shared, host, ResolvedHostnameFamily::Ipv4, ip_str);
        shared
    }

    /// Build a shared state with gateway IPs set, for `Group::Host` tests.
    fn shared_with_gateway() -> (SharedState, Ipv4Addr, Ipv6Addr) {
        let shared = SharedState::new(4);
        let v4 = Ipv4Addr::new(100, 96, 0, 1);
        let v6 = Ipv6Addr::new(0xfd42, 0x6d73, 0x62, 0, 0, 0, 0, 1);
        shared.set_gateway_ips(Some(v4), Some(v6));
        (shared, v4, v6)
    }

    fn egress_tcp(policy: &NetworkPolicy, ip_str: &str, shared: &SharedState) -> Action {
        policy.evaluate_egress(sock(ip_str, 443), Protocol::Tcp, shared)
    }

    fn allow_rule(dest: Destination) -> NetworkPolicy {
        NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![Rule::allow_egress(dest)],
        }
    }

    #[test]
    fn profiles_are_deduplicated_and_expanded_in_canonical_order() {
        let policy = NetworkPolicy::from_profiles([
            NetworkProfile::Host,
            NetworkProfile::Private,
            NetworkProfile::Public,
            NetworkProfile::Private,
        ]);

        assert_eq!(policy.default_egress, Action::Deny);
        assert_eq!(policy.default_ingress, Action::Allow);
        assert_eq!(policy.rules.len(), 4);
        assert_eq!(policy.rules[0].protocols, [Protocol::Udp, Protocol::Tcp]);
        assert_eq!(policy.rules[0].ports, [PortRange::single(53)]);
        for (rule, expected) in policy.rules[1..].iter().zip([
            DestinationGroup::Public,
            DestinationGroup::Private,
            DestinationGroup::Host,
        ]) {
            assert!(matches!(rule.destination, Destination::Group(group) if group == expected));
        }
    }

    #[test]
    fn empty_profile_set_has_no_implicit_dns_or_egress() {
        let policy = NetworkPolicy::from_profiles([]);
        assert_eq!(policy.default_egress, Action::Deny);
        assert_eq!(policy.default_ingress, Action::Allow);
        assert!(policy.rules.is_empty());
    }

    #[test]
    fn default_policy_is_the_public_profile() {
        let policy = NetworkPolicy::default();
        assert_eq!(policy.rules.len(), 2);
        assert!(matches!(
            policy.rules[1].destination,
            Destination::Group(DestinationGroup::Public)
        ));
    }

    #[test]
    fn profile_wire_names_are_stable() {
        assert_eq!(
            serde_json::to_string(&NetworkProfile::Public).unwrap(),
            "\"public\""
        );
        assert_eq!(
            serde_json::from_str::<NetworkProfile>("\"private\"").unwrap(),
            NetworkProfile::Private
        );
    }

    #[test]
    fn deny_dns_is_the_exact_action_inverse_of_allow_dns() {
        let allow = Rule::allow_dns();
        let deny = Rule::deny_dns();
        assert_eq!(deny.action, Action::Deny);
        assert_eq!(deny.direction, allow.direction);
        assert_eq!(deny.protocols, allow.protocols);
        assert_eq!(deny.ports, allow.ports);
        assert!(matches!(
            deny.destination,
            Destination::Group(DestinationGroup::Host)
        ));
    }

    /// Outbound TCP/443 allow rule pinned to a specific hostname,
    /// used by the multi-rule default-deny scenarios below.
    fn allow_domain_tcp_443(domain: &str) -> Rule {
        Rule {
            direction: Direction::Egress,
            destination: Destination::Domain(domain.parse().unwrap()),
            protocols: vec![Protocol::Tcp],
            ports: vec![PortRange::single(443)],
            action: Action::Allow,
        }
    }

    #[test]
    fn exact_domain_rules_match_resolved_hostnames() {
        let shared = shared_with_host("pypi.org", PYPI_V4);
        let policy = allow_rule(Destination::Domain("pypi.org".parse().unwrap()));
        assert!(egress_tcp(&policy, PYPI_V4, &shared).is_allow());
    }

    #[test]
    fn exact_domain_rules_normalize_user_input() {
        let shared = shared_with_host("pypi.org", PYPI_V4);
        let policy = allow_rule(Destination::Domain("PyPI.Org.".parse().unwrap()));
        assert!(egress_tcp(&policy, PYPI_V4, &shared).is_allow());
    }

    #[test]
    fn suffix_rules_match_resolved_hostnames() {
        let shared = shared_with_host("files.pythonhosted.org", FILES_V4);
        let policy = allow_rule(Destination::DomainSuffix(
            ".pythonhosted.org".parse().unwrap(),
        ));
        assert!(egress_tcp(&policy, FILES_V4, &shared).is_allow());
    }

    #[test]
    fn suffix_rules_normalize_user_input() {
        let shared = shared_with_host("files.pythonhosted.org", FILES_V4);
        let policy = allow_rule(Destination::DomainSuffix(
            ".PythonHosted.Org.".parse().unwrap(),
        ));
        assert!(egress_tcp(&policy, FILES_V4, &shared).is_allow());
    }

    #[test]
    fn matches_suffix_label_alignment_and_multibyte_hostnames() {
        // 14 bytes; the old byte-offset split landed inside the 3-byte
        // U+263A and panicked. Must simply not match.
        assert!(!matches_suffix("x\u{263A}aaaaaaaaaa", "example.com"));
        // A multi-byte label in front of the suffix still matches.
        assert!(matches_suffix("\u{263A}.example.com", "example.com"));
        // Apex, subdomain, disjoint, and leading-dot forms keep their
        // ASCII behaviour.
        assert!(matches_suffix("example.com", "example.com"));
        assert!(matches_suffix("a.example.com", "example.com"));
        assert!(!matches_suffix("evilexample.com", "example.com"));
        assert!(!matches_suffix(".example.com", "example.com"));
    }

    #[test]
    fn suffix_rules_do_not_panic_on_multibyte_sni() {
        let shared = shared_with_host("files.pythonhosted.org", FILES_V4);
        let policy = allow_rule(Destination::DomainSuffix(
            ".pythonhosted.org".parse().unwrap(),
        ));
        let eval = policy.evaluate_egress_with_source(
            sock(FILES_V4, 443),
            Protocol::Tcp,
            &shared,
            // 18 bytes against a 16-byte suffix: the old split at byte 2
            // fell inside U+263A.
            HostnameSource::Sni("x\u{263A}aaaaaaaaaaaaaa"),
        );
        assert_eq!(eval, EgressEvaluation::Deny);
    }

    #[test]
    fn unresolved_domain_rules_do_not_match_by_ip_alone() {
        let shared = SharedState::new(4);
        let policy = allow_rule(Destination::Domain("pypi.org".parse().unwrap()));
        assert!(egress_tcp(&policy, PYPI_V4, &shared).is_deny());
    }

    #[test]
    fn exact_domain_rules_match_resolved_hostnames_for_icmp() {
        let shared = shared_with_host("pypi.org", PYPI_V4);
        let policy = allow_rule(Destination::Domain("pypi.org".parse().unwrap()));
        assert!(
            policy
                .evaluate_egress_ip(ip(PYPI_V4), Protocol::Icmpv4, &shared)
                .is_allow()
        );
    }

    #[test]
    fn deserialized_policies_normalize_domain_values() {
        let shared = shared_with_host("pypi.org", PYPI_V4);
        let policy: NetworkPolicy = serde_json::from_str(
            r#"{
                "default_egress": "deny",
                "default_ingress": "allow",
                "rules": [
                    {
                        "direction": "egress",
                        "destination": { "domain": "PyPI.Org." },
                        "action": "allow"
                    }
                ]
            }"#,
        )
        .unwrap();
        assert!(egress_tcp(&policy, PYPI_V4, &shared).is_allow());
    }

    /// Default-deny policy with explicit allow rules for multiple
    /// hostnames on TCP/443. Both hostnames resolve via DNS first,
    /// populating the cache, and the subsequent connects must be
    /// allowed through the Domain rules.
    #[test]
    fn default_deny_allows_multiple_domain_rules_after_dns() {
        let shared = SharedState::new(4);
        cache(&shared, "pypi.org", ResolvedHostnameFamily::Ipv4, PYPI_V4);
        cache(
            &shared,
            "files.pythonhosted.org",
            ResolvedHostnameFamily::Ipv4,
            FILES_V4,
        );

        let policy = NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![
                allow_domain_tcp_443("pypi.org"),
                allow_domain_tcp_443("files.pythonhosted.org"),
            ],
        };

        assert!(
            policy
                .evaluate_egress(sock(PYPI_V4, 443), Protocol::Tcp, &shared)
                .is_allow(),
            "pypi.org:443 should be allowed after DNS resolution"
        );
        assert!(
            policy
                .evaluate_egress(sock(FILES_V4, 443), Protocol::Tcp, &shared)
                .is_allow(),
            "files.pythonhosted.org:443 should be allowed after DNS resolution"
        );
    }

    /// Cache has `pypi.org` -> IP, but the policy only allows
    /// `example.com`. A connection to `pypi.org`'s IP must not be
    /// allowed through the unrelated rule.
    #[test]
    fn domain_rule_does_not_match_other_cached_hostnames() {
        let shared = shared_with_host("pypi.org", PYPI_V4);
        let policy = allow_rule(Destination::Domain("example.com".parse().unwrap()));
        assert!(egress_tcp(&policy, PYPI_V4, &shared).is_deny());
    }

    /// A suffix `.pythonhosted.org` must also match the apex domain
    /// `pythonhosted.org` itself (a common source of confusion with
    /// naive suffix matching that checks only `.ends_with`).
    #[test]
    fn suffix_rule_matches_apex_domain_itself() {
        let shared = shared_with_host("pythonhosted.org", FILES_V4);
        let policy = allow_rule(Destination::DomainSuffix(
            ".pythonhosted.org".parse().unwrap(),
        ));
        assert!(egress_tcp(&policy, FILES_V4, &shared).is_allow());
    }

    /// `.pythonhosted.org` must not match `evilpythonhosted.org`: a
    /// naive `ends_with` check would pass, but the label-boundary
    /// guard (dot before the suffix) must reject it.
    #[test]
    fn suffix_rule_does_not_false_match_adjacent_domain() {
        let shared = shared_with_host("evilpythonhosted.org", FILES_V4);
        let policy = allow_rule(Destination::DomainSuffix(
            ".pythonhosted.org".parse().unwrap(),
        ));
        assert!(egress_tcp(&policy, FILES_V4, &shared).is_deny());
    }

    /// Shared-IP mitigation via rule ordering: a specific allow-Domain
    /// rule listed before a broad deny-Cidr rule must win under
    /// first-match-wins semantics, even when both would match the
    /// destination.
    #[test]
    fn allow_rule_before_deny_wins_on_shared_ip() {
        let shared = shared_with_host("pypi.org", PYPI_V4);
        let policy = NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![
                Rule::allow_egress(Destination::Domain("pypi.org".parse().unwrap())),
                Rule {
                    direction: Direction::Egress,
                    destination: Destination::Cidr("151.101.0.0/16".parse().unwrap()),
                    protocols: Vec::new(),
                    ports: Vec::new(),
                    action: Action::Deny,
                },
            ],
        };
        assert!(egress_tcp(&policy, PYPI_V4, &shared).is_allow());
    }

    #[test]
    fn cached_egress_reports_the_winning_udp_rule() {
        let shared = shared_with_host("files.pypi.org", PYPI_V4);
        let dst = sock(PYPI_V4, 443);
        let domain = Rule {
            protocols: vec![Protocol::Udp],
            ports: vec![PortRange::single(443)],
            ..Rule::allow_egress(Destination::Domain(name("files.pypi.org")))
        };
        let suffix = Rule::allow_egress(Destination::DomainSuffix(name("pypi.org")));
        let public = Rule::allow_egress(Destination::Group(DestinationGroup::Public));
        let cidr = Rule::allow_egress(Destination::Cidr("151.101.0.0/16".parse().unwrap()));
        let deny = Rule::deny_egress(Destination::Domain(name("files.pypi.org")));
        let unrelated = Rule::allow_egress(Destination::Domain(name("other.example")));
        let hostname_allow = EgressDecision {
            action: Action::Allow,
            allowed_by_hostname: true,
        };
        let address_or_default_allow = EgressDecision {
            action: Action::Allow,
            allowed_by_hostname: false,
        };
        let denied = EgressDecision {
            action: Action::Deny,
            allowed_by_hostname: false,
        };

        for (case, rules, expected) in [
            ("domain then default", vec![domain.clone()], hostname_allow),
            ("suffix", vec![suffix], hostname_allow),
            (
                "domain before Public",
                vec![domain.clone(), public.clone()],
                hostname_allow,
            ),
            (
                "Public before domain",
                vec![public.clone(), domain.clone()],
                address_or_default_allow,
            ),
            (
                "CIDR before domain",
                vec![cidr, domain],
                address_or_default_allow,
            ),
            ("default allow", vec![unrelated], address_or_default_allow),
            ("explicit deny before Public", vec![deny, public], denied),
        ] {
            let policy = NetworkPolicy {
                rules,
                ..NetworkPolicy::allow_all()
            };

            assert_eq!(
                policy.evaluate_cached_egress(dst, Protocol::Udp, &shared),
                expected,
                "{case}",
            );
        }
    }

    #[test]
    fn expired_dns_binding_does_not_grant_udp_egress() {
        let shared = SharedState::new(4);
        let dst = sock(PYPI_V4, 443);
        assert!(shared.cache_resolved_hostname(
            "pypi.org",
            ResolvedHostnameFamily::Ipv4,
            [dst.ip()],
            Duration::ZERO,
        ));
        let policy = allow_rule(Destination::Domain(name("pypi.org")));

        assert_eq!(
            policy.evaluate_cached_egress(dst, Protocol::Udp, &shared),
            EgressDecision {
                action: Action::Deny,
                allowed_by_hostname: false
            },
        );
    }

    /// Resolving only A (IPv4) must not grant access over IPv6, and
    /// vice versa. The family partition in the cache key guarantees
    /// independent refresh/expiry per address family.
    #[test]
    fn ipv4_and_ipv6_caches_are_independent() {
        let shared = shared_with_host("pypi.org", PYPI_V4);
        let policy = allow_rule(Destination::Domain("pypi.org".parse().unwrap()));
        assert!(
            egress_tcp(&policy, PYPI_V4, &shared).is_allow(),
            "cached IPv4 address should match"
        );
        assert!(
            egress_tcp(&policy, CLOUDFLARE_V6, &shared).is_deny(),
            "uncached IPv6 address must not match through an IPv4-only cache entry"
        );
    }

    // -- Group::Host -------------------------------------------------------

    #[test]
    fn group_host_matches_gateway_v4() {
        let (shared, gw4, _) = shared_with_gateway();
        let policy = NetworkPolicy {
            default_egress: Action::Allow,
            default_ingress: Action::Allow,
            rules: vec![Rule::deny_egress(Destination::Group(
                DestinationGroup::Host,
            ))],
        };
        let dst = SocketAddr::new(IpAddr::V4(gw4), 80);
        assert_eq!(
            policy.evaluate_egress(dst, Protocol::Tcp, &shared),
            Action::Deny
        );
    }

    #[test]
    fn group_host_matches_gateway_v6() {
        let (shared, _, gw6) = shared_with_gateway();
        let policy = NetworkPolicy {
            default_egress: Action::Allow,
            default_ingress: Action::Allow,
            rules: vec![Rule::deny_egress(Destination::Group(
                DestinationGroup::Host,
            ))],
        };
        let dst = SocketAddr::new(IpAddr::V6(gw6), 80);
        assert_eq!(
            policy.evaluate_egress(dst, Protocol::Tcp, &shared),
            Action::Deny
        );
    }

    #[test]
    fn group_host_does_not_match_other_ips() {
        let (shared, _, _) = shared_with_gateway();
        let policy = NetworkPolicy {
            default_egress: Action::Allow,
            default_ingress: Action::Allow,
            rules: vec![Rule::deny_egress(Destination::Group(
                DestinationGroup::Host,
            ))],
        };
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 80);
        assert_eq!(
            policy.evaluate_egress(dst, Protocol::Tcp, &shared),
            Action::Allow
        );
    }

    #[test]
    fn public_profile_denies_host_gateway() {
        let (shared, gw4, gw6) = shared_with_gateway();
        let policy = NetworkPolicy::from_profiles([NetworkProfile::Public]);

        let v4 = SocketAddr::new(IpAddr::V4(gw4), 80);
        assert_eq!(
            policy.evaluate_egress(v4, Protocol::Tcp, &shared),
            Action::Deny,
            "default policy should deny host via IPv4 gateway"
        );

        let v6 = SocketAddr::new(IpAddr::V6(gw6), 80);
        assert_eq!(
            policy.evaluate_egress(v6, Protocol::Tcp, &shared),
            Action::Deny,
            "default policy should deny host via IPv6 gateway (ULA fd42::/8)"
        );
    }

    #[test]
    fn public_profile_denies_private_ipv4_through_nat64() {
        let shared = SharedState::new(4);
        shared.set_nat64_prefixes(vec!["2001:db8:64::/96".parse().unwrap()]);
        let policy = NetworkPolicy::from_profiles([NetworkProfile::Public]);
        let dst = sock("2001:db8:64::a00:2", 80);

        assert_eq!(
            policy.evaluate_egress(dst, Protocol::Tcp, &shared),
            Action::Deny
        );
    }

    #[test]
    fn allow_all_policy_permits_host_gateway() {
        let (shared, gw4, _) = shared_with_gateway();
        let policy = NetworkPolicy::allow_all();
        let v4 = SocketAddr::new(IpAddr::V4(gw4), 80);
        assert_eq!(
            policy.evaluate_egress(v4, Protocol::Tcp, &shared),
            Action::Allow
        );
    }

    #[test]
    fn group_host_allow_overrides_private_deny_when_ordered_first() {
        let (shared, gw4, _) = shared_with_gateway();
        let mut policy = NetworkPolicy::from_profiles([NetworkProfile::Public]);
        policy.rules.insert(
            0,
            Rule::allow_egress(Destination::Group(DestinationGroup::Host)),
        );

        let v4 = SocketAddr::new(IpAddr::V4(gw4), 80);
        assert_eq!(
            policy.evaluate_egress(v4, Protocol::Tcp, &shared),
            Action::Allow
        );

        let other_private = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 80);
        assert_eq!(
            policy.evaluate_egress(other_private, Protocol::Tcp, &shared),
            Action::Deny,
            "non-host private destinations should still be blocked"
        );
    }

    /// Ingress default is Allow; empty ingress-applicable rules means
    /// all inbound traffic is permitted (today's unfiltered published-
    /// port behavior).
    #[test]
    fn default_ingress_allows_unfiltered_with_no_rules() {
        let shared = SharedState::new(4);
        let policy = NetworkPolicy::default();
        let peer = sock("198.51.100.10", 54321);
        assert!(
            policy
                .evaluate_ingress(peer, 8080, Protocol::Tcp, &shared)
                .is_allow()
        );
    }

    /// Single rule with `direction: Ingress` only fires for ingress
    /// evaluation, never for egress.
    #[test]
    fn ingress_rule_does_not_fire_on_egress() {
        let shared = SharedState::new(4);
        let policy = NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Deny,
            rules: vec![Rule::allow_ingress(Destination::Group(
                DestinationGroup::Private,
            ))],
        };
        // Egress to a private IP: ingress rule doesn't apply, falls to default_egress = Deny.
        assert!(
            policy
                .evaluate_egress(sock("10.0.0.5", 443), Protocol::Tcp, &shared)
                .is_deny()
        );
        // Ingress from a private peer: rule fires, allowed.
        assert!(
            policy
                .evaluate_ingress(sock("10.0.0.5", 54321), 8080, Protocol::Tcp, &shared)
                .is_allow()
        );
    }

    /// `Direction::Any` rule fires for evaluation in either direction.
    #[test]
    fn any_direction_rule_matches_egress_and_ingress() {
        let shared = SharedState::new(4);
        let policy = NetworkPolicy {
            default_egress: Action::Allow,
            default_ingress: Action::Allow,
            rules: vec![Rule::deny_any(Destination::Cidr(
                "1.2.3.4/32".parse().unwrap(),
            ))],
        };
        // Egress to 1.2.3.4: Any rule fires.
        assert!(
            policy
                .evaluate_egress(sock("1.2.3.4", 443), Protocol::Tcp, &shared)
                .is_deny()
        );
        // Ingress from 1.2.3.4: Any rule fires.
        assert!(
            policy
                .evaluate_ingress(sock("1.2.3.4", 54321), 8080, Protocol::Tcp, &shared)
                .is_deny()
        );
        // Egress to a different IP: rule doesn't match, falls to default_egress = Allow.
        assert!(
            policy
                .evaluate_egress(sock("8.8.8.8", 443), Protocol::Tcp, &shared)
                .is_allow()
        );
    }

    /// Wire-format casing: every field name and enum tag must serialize
    /// in snake_case, and the serializer's output must round-trip back to
    /// an equivalent value.
    #[test]
    fn serde_round_trip_uses_snake_case() {
        let policy = NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![
                Rule {
                    direction: Direction::Egress,
                    destination: Destination::Group(DestinationGroup::LinkLocal),
                    protocols: vec![Protocol::Tcp, Protocol::Icmpv4],
                    ports: vec![],
                    action: Action::Allow,
                },
                Rule {
                    direction: Direction::Any,
                    destination: Destination::DomainSuffix(".example.com".parse().unwrap()),
                    protocols: vec![],
                    ports: vec![],
                    action: Action::Deny,
                },
            ],
        };
        let json = serde_json::to_string(&policy).unwrap();

        // Field names: snake_case directly from Rust source (no rename needed).
        assert!(json.contains("\"default_egress\""), "JSON: {json}");
        assert!(json.contains("\"default_ingress\""), "JSON: {json}");
        // Enum tags: snake_case via rename_all on each enum.
        assert!(json.contains("\"egress\""), "JSON: {json}");
        assert!(json.contains("\"any\""), "JSON: {json}");
        assert!(json.contains("\"allow\""), "JSON: {json}");
        assert!(json.contains("\"deny\""), "JSON: {json}");
        assert!(json.contains("\"link_local\""), "JSON: {json}");
        assert!(json.contains("\"domain_suffix\""), "JSON: {json}");
        assert!(json.contains("\"icmpv4\""), "JSON: {json}");
        assert!(json.contains("\"tcp\""), "JSON: {json}");
        // No PascalCase residue.
        assert!(!json.contains("\"Egress\""), "JSON: {json}");
        assert!(!json.contains("\"Allow\""), "JSON: {json}");
        assert!(!json.contains("\"LinkLocal\""), "JSON: {json}");
        assert!(!json.contains("\"DomainSuffix\""), "JSON: {json}");
        // No camelCase residue.
        assert!(!json.contains("\"linkLocal\""), "JSON: {json}");
        assert!(!json.contains("\"domainSuffix\""), "JSON: {json}");
        assert!(!json.contains("\"defaultEgress\""), "JSON: {json}");

        // Round-trip back: must parse and produce a structurally equivalent value.
        let back: NetworkPolicy = serde_json::from_str(&json).unwrap();
        assert_eq!(back.rules.len(), policy.rules.len());
        assert!(matches!(back.default_egress, Action::Deny));
        assert!(matches!(back.default_ingress, Action::Allow));
        assert!(matches!(back.rules[0].direction, Direction::Egress));
        assert!(matches!(back.rules[1].direction, Direction::Any));
    }

    /// Multi-protocol rule: TCP-or-UDP both match.
    #[test]
    fn multi_protocol_rule_matches_any_listed() {
        let shared = SharedState::new(4);
        let policy = NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![Rule {
                direction: Direction::Egress,
                destination: Destination::Group(DestinationGroup::Public),
                protocols: vec![Protocol::Tcp, Protocol::Udp],
                ports: vec![PortRange::single(443)],
                action: Action::Allow,
            }],
        };
        assert!(
            policy
                .evaluate_egress(sock("8.8.8.8", 443), Protocol::Tcp, &shared)
                .is_allow()
        );
        assert!(
            policy
                .evaluate_egress(sock("8.8.8.8", 443), Protocol::Udp, &shared)
                .is_allow()
        );
        // Different protocol — doesn't match, falls to default_egress.
        assert!(
            policy
                .evaluate_egress(sock("8.8.8.8", 443), Protocol::Icmpv4, &shared)
                .is_deny()
        );
    }

    /// Multi-port rule: 80 OR 443 both match.
    #[test]
    fn multi_port_rule_matches_any_listed() {
        let shared = SharedState::new(4);
        let policy = NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![Rule {
                direction: Direction::Egress,
                destination: Destination::Group(DestinationGroup::Public),
                protocols: vec![Protocol::Tcp],
                ports: vec![PortRange::single(80), PortRange::single(443)],
                action: Action::Allow,
            }],
        };
        assert!(
            policy
                .evaluate_egress(sock("8.8.8.8", 80), Protocol::Tcp, &shared)
                .is_allow()
        );
        assert!(
            policy
                .evaluate_egress(sock("8.8.8.8", 443), Protocol::Tcp, &shared)
                .is_allow()
        );
        // Different port — doesn't match, falls to default_egress.
        assert!(
            policy
                .evaluate_egress(sock("8.8.8.8", 8080), Protocol::Tcp, &shared)
                .is_deny()
        );
    }

    /// The `Public` group matches IPs that are not in any of the other
    /// categories.
    #[test]
    fn public_group_matches_complement_of_other_categories() {
        let shared = SharedState::new(4);
        let policy = allow_rule(Destination::Group(DestinationGroup::Public));

        // Public IPs (8.8.8.8, an arbitrary non-private routable) are allowed.
        assert!(egress_tcp(&policy, "8.8.8.8", &shared).is_allow());
        // Private IPs are not in Public.
        assert!(egress_tcp(&policy, "10.0.0.5", &shared).is_deny());
        // Loopback is not in Public.
        assert!(egress_tcp(&policy, "127.0.0.1", &shared).is_deny());
        // Metadata is not in Public.
        assert!(egress_tcp(&policy, "169.254.169.254", &shared).is_deny());
        // Unspecified addresses are reserved and do not belong to Public.
        assert!(egress_tcp(&policy, "0.0.0.0", &shared).is_deny());
        assert!(egress_tcp(&policy, "::", &shared).is_deny());
    }

    //----------------------------------------------------------------------------------------------
    // evaluate_dns_query
    //----------------------------------------------------------------------------------------------

    fn deny_domain_policy(dest: Destination) -> NetworkPolicy {
        NetworkPolicy {
            default_egress: Action::Allow,
            default_ingress: Action::Allow,
            rules: vec![Rule::deny_egress(dest)],
        }
    }

    fn name(s: &str) -> DomainName {
        s.parse().expect("valid domain name")
    }

    #[test]
    fn evaluate_dns_query_matches_exact_domain() {
        let policy = deny_domain_policy(Destination::Domain(name("evil.com")));
        assert_eq!(
            policy.evaluate_dns_query(&name("evil.com"), Protocol::Udp, 53),
            Action::Deny
        );
        assert_eq!(
            policy.evaluate_dns_query(&name("good.com"), Protocol::Udp, 53),
            Action::Allow
        );
    }

    #[test]
    fn evaluate_dns_query_matches_suffix_apex_and_subdomain() {
        let policy = deny_domain_policy(Destination::DomainSuffix(name(".evil.com")));
        assert_eq!(
            policy.evaluate_dns_query(&name("evil.com"), Protocol::Udp, 53),
            Action::Deny,
            "apex must match"
        );
        assert_eq!(
            policy.evaluate_dns_query(&name("foo.evil.com"), Protocol::Udp, 53),
            Action::Deny,
            "subdomain must match"
        );
        assert_eq!(
            policy.evaluate_dns_query(&name("deep.sub.evil.com"), Protocol::Udp, 53),
            Action::Deny,
            "deeper subdomain must match"
        );
    }

    #[test]
    fn evaluate_dns_query_does_not_match_disjoint_suffix() {
        let policy = deny_domain_policy(Destination::DomainSuffix(name(".evil.com")));
        assert_eq!(
            policy.evaluate_dns_query(&name("notevil.com"), Protocol::Udp, 53),
            Action::Allow
        );
    }

    #[test]
    fn evaluate_dns_query_matches_any_but_not_ip_destinations() {
        let policy = NetworkPolicy {
            default_egress: Action::Allow,
            default_ingress: Action::Allow,
            rules: vec![
                Rule::deny_egress(Destination::Any),
                Rule::deny_egress(Destination::Cidr("10.0.0.0/8".parse().unwrap())),
                Rule::deny_egress(Destination::Group(DestinationGroup::Public)),
            ],
        };
        assert_eq!(
            policy.evaluate_dns_query(&name("anything.example"), Protocol::Udp, 53),
            Action::Deny
        );

        let policy = NetworkPolicy {
            default_egress: Action::Allow,
            default_ingress: Action::Allow,
            rules: vec![
                Rule::deny_egress(Destination::Cidr("10.0.0.0/8".parse().unwrap())),
                Rule::deny_egress(Destination::Group(DestinationGroup::Public)),
            ],
        };
        assert_eq!(
            policy.evaluate_dns_query(&name("anything.example"), Protocol::Udp, 53),
            Action::Allow
        );
    }

    #[test]
    fn evaluate_dns_query_group_host_grants_dns_under_deny_by_default() {
        // `Group::Host` represents the gateway forwarder the query is
        // delivered to, so it is the one IP-based destination honored
        // at DNS-decision time. Its protocol/port filter still applies.
        let policy = NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![Rule::allow_dns()],
        };
        assert_eq!(
            policy.evaluate_dns_query(&name("example.com"), Protocol::Udp, 53),
            Action::Allow
        );
        assert_eq!(
            policy.evaluate_dns_query(&name("example.com"), Protocol::Tcp, 53),
            Action::Allow
        );
        // DoT (TCP/853) is intentionally not covered by `allow_dns()`.
        assert_eq!(
            policy.evaluate_dns_query(&name("example.com"), Protocol::Tcp, 853),
            Action::Deny
        );
    }

    #[test]
    fn evaluate_dns_query_group_host_respects_protocol_port_filter() {
        // A `Group::Host udp/53` allow rule grants UDP DNS but not
        // TCP fallback or DoT.
        let policy = NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![Rule {
                direction: Direction::Egress,
                destination: Destination::Group(DestinationGroup::Host),
                protocols: vec![Protocol::Udp],
                ports: vec![PortRange::single(53)],
                action: Action::Allow,
            }],
        };
        assert_eq!(
            policy.evaluate_dns_query(&name("example.com"), Protocol::Udp, 53),
            Action::Allow
        );
        assert_eq!(
            policy.evaluate_dns_query(&name("example.com"), Protocol::Tcp, 53),
            Action::Deny
        );
    }

    #[test]
    fn evaluate_dns_query_first_match_wins_when_allow_precedes_deny() {
        let policy = NetworkPolicy {
            default_egress: Action::Allow,
            default_ingress: Action::Allow,
            rules: vec![
                Rule::allow_egress(Destination::Domain(name("evil.com"))),
                Rule::deny_egress(Destination::DomainSuffix(name(".evil.com"))),
            ],
        };
        // Allow rule comes first; DNS resolution must proceed.
        assert_eq!(
            policy.evaluate_dns_query(&name("evil.com"), Protocol::Udp, 53),
            Action::Allow
        );
        // Deny suffix still catches subdomains the allow rule didn't cover.
        assert_eq!(
            policy.evaluate_dns_query(&name("foo.evil.com"), Protocol::Udp, 53),
            Action::Deny
        );
    }

    #[test]
    fn evaluate_dns_query_domain_rules_ignore_port_and_protocol_filters() {
        let policy = NetworkPolicy {
            default_egress: Action::Allow,
            default_ingress: Action::Allow,
            rules: vec![Rule {
                direction: Direction::Egress,
                destination: Destination::Domain(name("evil.com")),
                protocols: vec![Protocol::Tcp],
                ports: vec![PortRange::single(443)],
                action: Action::Deny,
            }],
        };
        assert_eq!(
            policy.evaluate_dns_query(&name("evil.com"), Protocol::Udp, 53),
            Action::Deny
        );
        assert_eq!(
            policy.evaluate_dns_query(&name("evil.com"), Protocol::Tcp, 443),
            Action::Deny
        );

        let policy = NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![Rule {
                direction: Direction::Egress,
                destination: Destination::Domain(name("good.com")),
                protocols: vec![Protocol::Tcp],
                ports: vec![PortRange::single(443)],
                action: Action::Allow,
            }],
        };
        assert_eq!(
            policy.evaluate_dns_query(&name("good.com"), Protocol::Udp, 53),
            Action::Allow
        );
    }

    #[test]
    fn evaluate_dns_query_uses_default_egress() {
        let policy = NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![],
        };
        assert_eq!(
            policy.evaluate_dns_query(&name("anything.example"), Protocol::Udp, 53),
            Action::Deny
        );
    }

    #[test]
    fn evaluate_dns_query_allows_broad_udp_rule() {
        let policy = NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![Rule {
                direction: Direction::Egress,
                destination: Destination::Any,
                protocols: vec![Protocol::Udp],
                ports: vec![],
                action: Action::Allow,
            }],
        };
        assert_eq!(
            policy.evaluate_dns_query(&name("anything.example"), Protocol::Udp, 53),
            Action::Allow
        );
        assert_eq!(
            policy.evaluate_dns_query(&name("anything.example"), Protocol::Tcp, 53),
            Action::Deny
        );
    }

    #[test]
    fn evaluate_dns_query_without_name_uses_any_rules_and_default() {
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
            policy.evaluate_dns_query_without_name(Protocol::Udp, 53),
            Action::Allow
        );
        assert_eq!(
            policy.evaluate_dns_query_without_name(Protocol::Tcp, 53),
            Action::Deny
        );

        let policy = NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![Rule::allow_egress(Destination::Domain(name("example.com")))],
        };
        assert_eq!(
            policy.evaluate_dns_query_without_name(Protocol::Udp, 53),
            Action::Deny
        );
    }

    #[test]
    fn evaluate_dns_query_skips_ingress_only_rules() {
        let policy = NetworkPolicy {
            default_egress: Action::Allow,
            default_ingress: Action::Allow,
            rules: vec![Rule::deny_ingress(Destination::Domain(name("evil.com")))],
        };
        assert_eq!(
            policy.evaluate_dns_query(&name("evil.com"), Protocol::Udp, 53),
            Action::Allow
        );
    }

    #[test]
    fn evaluate_dns_query_any_direction_rule_applies() {
        let policy = NetworkPolicy {
            default_egress: Action::Allow,
            default_ingress: Action::Allow,
            rules: vec![Rule::deny_any(Destination::Domain(name("evil.com")))],
        };
        assert_eq!(
            policy.evaluate_dns_query(&name("evil.com"), Protocol::Udp, 53),
            Action::Deny
        );
    }

    //----------------------------------------------------------------------------------------------
    // egress_denied_by_default
    //----------------------------------------------------------------------------------------------

    /// Allow-list policy, unknown IP: no rule matches, default deny.
    /// This is the "host is not on the allow list" case the HTTP 403
    /// answer is for.
    #[test]
    fn denied_by_default_when_no_allow_rule_matches() {
        let shared = SharedState::new(4);
        let policy = allow_rule(Destination::Domain(name("pypi.org")));
        assert!(policy.egress_denied_by_default(
            sock(PYPI_V4, 443),
            Protocol::Tcp,
            &shared,
            HostnameSource::CacheOnly,
        ));
        // A bare deny-all is also "by default".
        assert!(NetworkPolicy::none().egress_denied_by_default(
            sock(PYPI_V4, 80),
            Protocol::Tcp,
            &shared,
            HostnameSource::Deferred,
        ));
    }

    /// An explicit deny rule (group, CIDR, or domain) is not "by default".
    #[test]
    fn explicit_deny_rules_are_not_denied_by_default() {
        let shared = SharedState::new(4);
        let group_deny = NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![Rule::deny_egress(Destination::Group(
                DestinationGroup::Public,
            ))],
        };
        assert!(!group_deny.egress_denied_by_default(
            sock(PYPI_V4, 443),
            Protocol::Tcp,
            &shared,
            HostnameSource::Deferred,
        ));
        let domain_deny = deny_domain_policy(Destination::Domain(name("evil.com")));
        assert!(!domain_deny.egress_denied_by_default(
            sock(PYPI_V4, 443),
            Protocol::Tcp,
            &shared,
            HostnameSource::Sni("evil.com"),
        ));
    }

    /// Allowed or deferred flows are never "denied by default".
    #[test]
    fn allowed_and_deferred_flows_are_not_denied_by_default() {
        let shared = shared_with_host("pypi.org", PYPI_V4);
        let policy = allow_rule(Destination::Domain(name("pypi.org")));
        assert!(!policy.egress_denied_by_default(
            sock(PYPI_V4, 443),
            Protocol::Tcp,
            &shared,
            HostnameSource::Deferred,
        ));
        assert!(!NetworkPolicy::allow_all().egress_denied_by_default(
            sock(PYPI_V4, 443),
            Protocol::Tcp,
            &shared,
            HostnameSource::Deferred,
        ));
    }

    //----------------------------------------------------------------------------------------------
    // evaluate_egress_with_source / HostnameSource
    //----------------------------------------------------------------------------------------------

    /// Shared-CDN: IP X resolved to both `evil.com` and `pypi.org`;
    /// policy allows `pypi.org`; SNI claims `pypi.org`. SNI matches the
    /// rule AND the cache has a `pypi.org` binding for X, so the
    /// connection is allowed. Legitimate path the SNI+cache AND-check
    /// must not block.
    #[test]
    fn hostname_source_sni_allows_when_cache_pins_claimed_name() {
        let shared = shared_with_host("evil.com", PYPI_V4);
        cache(&shared, "pypi.org", ResolvedHostnameFamily::Ipv4, PYPI_V4);
        let policy = allow_rule(Destination::Domain(name("pypi.org")));
        let eval = policy.evaluate_egress_with_source(
            sock(PYPI_V4, 443),
            Protocol::Tcp,
            &shared,
            HostnameSource::Sni("pypi.org"),
        );
        assert_eq!(eval, EgressEvaluation::Allow);
    }

    /// SNI spoof: cache has `evil.com` only for IP X; the guest aims
    /// at X and claims SNI `pypi.org`. Byte-equality with the rule
    /// would pass, but no DNS lookup ever bound `pypi.org` to X, so
    /// the cache check fails and the connection is denied. This is
    /// the lax-SNI server spoof.
    #[test]
    fn hostname_source_sni_denies_spoofed_claim_on_unrelated_ip() {
        let shared = shared_with_host("evil.com", PYPI_V4);
        let policy = allow_rule(Destination::Domain(name("pypi.org")));
        let eval = policy.evaluate_egress_with_source(
            sock(PYPI_V4, 443),
            Protocol::Tcp,
            &shared,
            HostnameSource::Sni("pypi.org"),
        );
        assert_eq!(eval, EgressEvaluation::Deny);
    }

    /// Hard-coded IP, no DNS lookup at all: cache is empty for X.
    /// Even if SNI matches the rule's domain, with no binding the
    /// connection is denied. Same spoof pattern, simpler form.
    #[test]
    fn hostname_source_sni_denies_when_cache_has_no_binding_for_ip() {
        let shared = SharedState::new(4);
        let policy = allow_rule(Destination::Domain(name("pypi.org")));
        let eval = policy.evaluate_egress_with_source(
            sock(PYPI_V4, 443),
            Protocol::Tcp,
            &shared,
            HostnameSource::Sni("pypi.org"),
        );
        assert_eq!(eval, EgressEvaluation::Deny);
    }

    #[test]
    fn deny_rule_sni_matches_exact_domain_without_cache_binding() {
        let shared = SharedState::new(4);
        let policy = deny_domain_policy(Destination::Domain(name("evil.com")));
        let eval = policy.evaluate_egress_with_source(
            sock(PYPI_V4, 443),
            Protocol::Tcp,
            &shared,
            HostnameSource::Sni("evil.com"),
        );
        assert_eq!(eval, EgressEvaluation::Deny);
    }

    #[test]
    fn deny_rule_sni_matches_domain_suffix_without_cache_binding() {
        let shared = SharedState::new(4);
        let policy = deny_domain_policy(Destination::DomainSuffix(name(".evil.com")));
        let eval = policy.evaluate_egress_with_source(
            sock(PYPI_V4, 443),
            Protocol::Tcp,
            &shared,
            HostnameSource::Sni("api.evil.com"),
        );
        assert_eq!(eval, EgressEvaluation::Deny);
    }

    #[test]
    fn deny_rule_sni_matches_exact_domain_with_cache_binding() {
        let shared = shared_with_host("evil.com", PYPI_V4);
        let policy = deny_domain_policy(Destination::Domain(name("evil.com")));
        let eval = policy.evaluate_egress_with_source(
            sock(PYPI_V4, 443),
            Protocol::Tcp,
            &shared,
            HostnameSource::Sni("evil.com"),
        );
        assert_eq!(eval, EgressEvaluation::Deny);
    }

    /// Cache says IP X corresponds to `pypi.org`; policy allows
    /// `pypi.org`; SNI says `evil.com`. SNI byte-equality fails
    /// against the rule, so the connection is denied regardless of
    /// the cache.
    #[test]
    fn hostname_source_sni_denies_when_claim_does_not_match_rule() {
        let shared = shared_with_host("pypi.org", PYPI_V4);
        let policy = allow_rule(Destination::Domain(name("pypi.org")));
        let eval = policy.evaluate_egress_with_source(
            sock(PYPI_V4, 443),
            Protocol::Tcp,
            &shared,
            HostnameSource::Sni("evil.com"),
        );
        assert_eq!(eval, EgressEvaluation::Deny);
    }

    /// A SYN has no hostname yet. Deferral permits first-flight inspection,
    /// but neither SNI nor a raw IP authorizes traffic without fresh DNS.
    #[test]
    fn hostname_allow_defers_without_authorizing_an_unbound_address() {
        for (destination, address, hostname) in [
            (Destination::Domain(name("pypi.org")), PYPI_V4, "pypi.org"),
            (
                Destination::Domain(name("cloudflare.com")),
                CLOUDFLARE_V6,
                "cloudflare.com",
            ),
            (
                Destination::Domain(name("pypi.org")),
                "::ffff:151.101.0.223",
                "pypi.org",
            ),
            (
                Destination::DomainSuffix(name("pythonhosted.org")),
                FILES_V4,
                "files.pythonhosted.org",
            ),
        ] {
            let shared = SharedState::new(4);
            let policy = allow_rule(destination);
            let destination = sock(address, 443);

            assert_eq!(
                policy.evaluate_egress_with_source(
                    destination,
                    Protocol::Tcp,
                    &shared,
                    HostnameSource::Deferred
                ),
                EgressEvaluation::DeferUntilHostname
            );
            assert_eq!(
                policy.evaluate_egress_with_source(
                    destination,
                    Protocol::Tcp,
                    &shared,
                    HostnameSource::Sni(hostname)
                ),
                EgressEvaluation::Deny
            );
            assert_eq!(
                policy.evaluate_egress(destination, Protocol::Tcp, &shared),
                Action::Deny
            );
        }
    }

    /// Deferred mode: deny-Domain rules still defer under default-allow
    /// so direct-IP connections can be blocked once SNI appears.
    #[test]
    fn deferred_deny_domain_with_default_allow_still_defers() {
        let shared = SharedState::new(4);
        let policy = NetworkPolicy {
            default_egress: Action::Allow,
            default_ingress: Action::Allow,
            rules: vec![Rule::deny_egress(Destination::Domain(name("evil.com")))],
        };
        let eval = policy.evaluate_egress_with_source(
            sock(PYPI_V4, 443),
            Protocol::Tcp,
            &shared,
            HostnameSource::Deferred,
        );
        assert_eq!(eval, EgressEvaluation::DeferUntilHostname);
    }

    #[test]
    fn unrelated_domain_allow_preserves_later_policy_decisions() {
        let shared = SharedState::new(4);
        let address = sock(PYPI_V4, 443);
        for tail in [
            Rule::allow_egress(Destination::Group(DestinationGroup::Public)),
            Rule::allow_egress(Destination::Cidr("151.101.0.0/16".parse().unwrap())),
        ] {
            let mut policy = NetworkPolicy::none();
            policy.rules = vec![
                Rule::allow_egress(Destination::Domain(name("allowed.example"))),
                tail,
            ];
            assert_eq!(
                policy.evaluate_egress_with_source(
                    address,
                    Protocol::Tcp,
                    &shared,
                    HostnameSource::Deferred
                ),
                EgressEvaluation::Allow
            );

            policy.rules.insert(
                1,
                Rule::deny_egress(Destination::Domain(name("blocked.example"))),
            );
            assert_eq!(
                policy.evaluate_egress_with_source(
                    address,
                    Protocol::Tcp,
                    &shared,
                    HostnameSource::Deferred
                ),
                EgressEvaluation::DeferUntilHostname
            );
            assert_eq!(
                policy.evaluate_egress_with_source(
                    address,
                    Protocol::Tcp,
                    &shared,
                    HostnameSource::Sni("blocked.example")
                ),
                EgressEvaluation::Deny
            );
        }
    }

    /// Deferred mode: a deny-Domain rule before an IP-layer allow must
    /// defer so SNI can choose between the domain deny and the later
    /// raw-IP allow.
    #[test]
    fn deferred_deny_domain_with_later_ip_allow_defers() {
        let shared = SharedState::new(4);
        let policy = NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![
                Rule::deny_egress(Destination::Domain(name("evil.com"))),
                Rule::allow_egress(Destination::Cidr("151.101.0.0/16".parse().unwrap())),
            ],
        };
        let eval = policy.evaluate_egress_with_source(
            sock(PYPI_V4, 443),
            Protocol::Tcp,
            &shared,
            HostnameSource::Deferred,
        );
        assert_eq!(eval, EgressEvaluation::DeferUntilHostname);
    }

    /// Deferred mode: if the tail would hit an IP-layer deny before any
    /// allow, a preceding deny-Domain rule does not need first-flight
    /// evidence because the flow is denied either way.
    #[test]
    fn deferred_deny_domain_with_later_ip_deny_does_not_defer() {
        let shared = SharedState::new(4);
        let policy = NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![
                Rule::deny_egress(Destination::Domain(name("evil.com"))),
                Rule::deny_egress(Destination::Cidr("151.101.0.0/16".parse().unwrap())),
                Rule::allow_egress(Destination::Any),
            ],
        };
        let eval = policy.evaluate_egress_with_source(
            sock(PYPI_V4, 443),
            Protocol::Tcp,
            &shared,
            HostnameSource::Deferred,
        );
        assert_eq!(eval, EgressEvaluation::Deny);
    }

    /// An earlier matching IP-layer allow wins before the deferred
    /// Domain rule is reached — SYN proceeds without deferral.
    #[test]
    fn deferred_returns_allow_for_earlier_matching_cidr_allow() {
        let shared = SharedState::new(4);
        let policy = NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![
                Rule::allow_egress(Destination::Cidr("151.101.0.0/16".parse().unwrap())),
                Rule::allow_egress(Destination::Domain(name("pypi.org"))),
            ],
        };
        let eval = policy.evaluate_egress_with_source(
            sock(PYPI_V4, 443),
            Protocol::Tcp,
            &shared,
            HostnameSource::Deferred,
        );
        assert_eq!(eval, EgressEvaluation::Allow);
    }

    /// An earlier matching IP-layer deny wins before any Domain rule —
    /// SYN dropped at the IP layer.
    #[test]
    fn deferred_returns_deny_for_earlier_matching_cidr_deny() {
        let shared = SharedState::new(4);
        let policy = NetworkPolicy {
            default_egress: Action::Allow,
            default_ingress: Action::Allow,
            rules: vec![
                Rule::deny_egress(Destination::Cidr("151.101.0.0/16".parse().unwrap())),
                Rule::allow_egress(Destination::Domain(name("pypi.org"))),
            ],
        };
        let eval = policy.evaluate_egress_with_source(
            sock(PYPI_V4, 443),
            Protocol::Tcp,
            &shared,
            HostnameSource::Deferred,
        );
        assert_eq!(eval, EgressEvaluation::Deny);
    }

    /// Domain rules pruned by the protocol or port filter never match
    /// in `Deferred` mode — they don't trigger deferral, the walk falls
    /// through to whatever comes next (here, the default action).
    #[test]
    fn deferred_skips_domain_rule_pruned_by_protocol_or_port_filter() {
        let shared = SharedState::new(4);
        let policy = NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![Rule {
                direction: Direction::Egress,
                destination: Destination::Domain(name("pypi.org")),
                protocols: vec![Protocol::Udp], // wrong protocol
                ports: vec![],
                action: Action::Allow,
            }],
        };
        let eval = policy.evaluate_egress_with_source(
            sock(PYPI_V4, 443),
            Protocol::Tcp,
            &shared,
            HostnameSource::Deferred,
        );
        assert_eq!(eval, EgressEvaluation::Deny);

        let policy_port = NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![Rule {
                direction: Direction::Egress,
                destination: Destination::Domain(name("pypi.org")),
                protocols: vec![],
                ports: vec![PortRange::single(80)], // wrong port
                action: Action::Allow,
            }],
        };
        let eval = policy_port.evaluate_egress_with_source(
            sock(PYPI_V4, 443),
            Protocol::Tcp,
            &shared,
            HostnameSource::Deferred,
        );
        assert_eq!(eval, EgressEvaluation::Deny);
    }

    /// `evaluate_egress_with_source(CacheOnly)` reproduces the exact
    /// behaviour of the back-compat `evaluate_egress` wrapper.
    #[test]
    fn cache_only_source_matches_evaluate_egress_wrapper() {
        let shared = shared_with_host("pypi.org", PYPI_V4);
        let policy = allow_rule(Destination::Domain(name("pypi.org")));
        let dst = sock(PYPI_V4, 443);

        let wrapper = policy.evaluate_egress(dst, Protocol::Tcp, &shared);
        let with_source = policy.evaluate_egress_with_source(
            dst,
            Protocol::Tcp,
            &shared,
            HostnameSource::CacheOnly,
        );
        assert_eq!(wrapper, Action::Allow);
        assert_eq!(with_source, EgressEvaluation::Allow);
    }

    /// `Sni` against a `DomainSuffix` rule: label-aware suffix match
    /// AND a cache binding tying any name under the suffix to the IP.
    /// Genuine traffic that resolved the name first passes.
    #[test]
    fn hostname_source_sni_matches_domain_suffix_with_cache_binding() {
        let shared = shared_with_host("files.pythonhosted.org", FILES_V4);
        let policy = allow_rule(Destination::DomainSuffix(name(".pythonhosted.org")));
        let eval = policy.evaluate_egress_with_source(
            sock(FILES_V4, 443),
            Protocol::Tcp,
            &shared,
            HostnameSource::Sni("files.pythonhosted.org"),
        );
        assert_eq!(eval, EgressEvaluation::Allow);
    }

    /// `Sni` against a `DomainSuffix` rule with no cache binding for
    /// the IP. SNI byte-matches the suffix but no DNS lookup tied any
    /// `*.pythonhosted.org` name to the destination — denied.
    #[test]
    fn hostname_source_sni_denies_domain_suffix_without_cache_binding() {
        let shared = SharedState::new(4);
        let policy = allow_rule(Destination::DomainSuffix(name(".pythonhosted.org")));
        let eval = policy.evaluate_egress_with_source(
            sock(FILES_V4, 443),
            Protocol::Tcp,
            &shared,
            HostnameSource::Sni("files.pythonhosted.org"),
        );
        assert_eq!(eval, EgressEvaluation::Deny);
    }

    /// `Sni` against a `DomainSuffix` rule where the cache binds a
    /// sibling subdomain. The suffix-allow intent covers any name
    /// under the suffix, so an IP resolved as `other.pythonhosted.org`
    /// can serve a different subdomain via SNI. Real shared-CDN case.
    #[test]
    fn hostname_source_sni_domain_suffix_allows_sibling_cache_binding() {
        let shared = shared_with_host("other.pythonhosted.org", FILES_V4);
        let policy = allow_rule(Destination::DomainSuffix(name(".pythonhosted.org")));
        let eval = policy.evaluate_egress_with_source(
            sock(FILES_V4, 443),
            Protocol::Tcp,
            &shared,
            HostnameSource::Sni("files.pythonhosted.org"),
        );
        assert_eq!(eval, EgressEvaluation::Allow);
    }

    #[test]
    fn hostname_allow_detection_tracks_matching_domain_allow() {
        let shared = shared_with_host("pypi.org", PYPI_V4);
        let policy = allow_rule(Destination::Domain(name("pypi.org")));

        assert!(policy.allows_egress_via_hostname(
            sock(PYPI_V4, 443),
            Protocol::Tcp,
            &shared,
            HostnameSource::Sni("pypi.org"),
        ));
    }

    #[test]
    fn hostname_allow_detection_ignores_default_allow() {
        let shared = SharedState::new(4);
        let policy = NetworkPolicy {
            default_egress: Action::Allow,
            default_ingress: Action::Allow,
            rules: vec![Rule::deny_egress(Destination::Domain(name(
                "blocked.example",
            )))],
        };

        assert!(!policy.allows_egress_via_hostname(
            sock(PYPI_V4, 443),
            Protocol::Tcp,
            &shared,
            HostnameSource::Sni("pypi.org"),
        ));
    }

    #[test]
    fn hostname_allow_detection_ignores_address_allow() {
        let shared = SharedState::new(4);
        let policy = allow_rule(Destination::Cidr("151.101.0.0/16".parse().unwrap()));

        assert!(!policy.allows_egress_via_hostname(
            sock(PYPI_V4, 443),
            Protocol::Tcp,
            &shared,
            HostnameSource::Sni("pypi.org"),
        ));
    }

    /// `From<EgressEvaluation> for Action` debug-panics on
    /// `DeferUntilHostname`; in release it falls back to `Deny`. The
    /// debug panic is what makes the wrapper safe.
    #[test]
    #[should_panic(expected = "DeferUntilHostname")]
    fn defer_through_action_conversion_debug_panics() {
        let _: Action = EgressEvaluation::DeferUntilHostname.into();
    }

    //----------------------------------------------------------------------------------------------
    // NetworkPolicy::deny_domains / deny_domain_suffixes (and allow_*)
    //----------------------------------------------------------------------------------------------

    #[test]
    fn deny_domains_prepends_one_rule_per_name() {
        let policy = NetworkPolicy {
            default_egress: Action::Allow,
            default_ingress: Action::Allow,
            rules: vec![Rule::allow_egress(Destination::Group(
                DestinationGroup::Public,
            ))],
        };
        let policy = policy
            .deny_domains(["evil.com", "tracker.example"])
            .unwrap();
        assert_eq!(policy.rules.len(), 3);
        // Prepended in input order; existing allow Public moves to the back.
        assert!(matches!(
            &policy.rules[0],
            Rule { action: Action::Deny, destination: Destination::Domain(d), .. }
                if d.as_str() == "evil.com"
        ));
        assert!(matches!(
            &policy.rules[1],
            Rule { action: Action::Deny, destination: Destination::Domain(d), .. }
                if d.as_str() == "tracker.example"
        ));
        assert!(matches!(
            &policy.rules[2].destination,
            Destination::Group(DestinationGroup::Public),
        ));
    }

    /// Prepending matters: appended denies are shadowed by an earlier
    /// `allow Public` rule when the denied domain resolves to a public
    /// IP. Verifies the helper makes the deny actually fire.
    #[test]
    fn deny_domains_outranks_existing_allow_public() {
        let shared = shared_with_host("evil.com", PYPI_V4);
        let policy = NetworkPolicy::default().deny_domains(["evil.com"]).unwrap();
        assert!(egress_tcp(&policy, PYPI_V4, &shared).is_deny());
    }

    #[test]
    fn deny_domain_suffixes_prepends_suffix_rules() {
        let policy = NetworkPolicy {
            default_egress: Action::Allow,
            default_ingress: Action::Allow,
            rules: vec![],
        };
        let policy = policy.deny_domain_suffixes([".evil.com"]).unwrap();
        assert!(matches!(
            &policy.rules[0],
            Rule {
                action: Action::Deny,
                destination: Destination::DomainSuffix(_),
                ..
            }
        ));
    }

    #[test]
    fn allow_domains_and_deny_domains_chain() {
        let policy = NetworkPolicy::default()
            .deny_domains(["evil.com"])
            .unwrap()
            .allow_domains(["pypi.org"])
            .unwrap();
        // Last call prepends, so allow pypi.org comes before deny evil.com.
        assert!(matches!(
            &policy.rules[0],
            Rule { action: Action::Allow, destination: Destination::Domain(d), .. }
                if d.as_str() == "pypi.org"
        ));
        assert!(matches!(
            &policy.rules[1],
            Rule { action: Action::Deny, destination: Destination::Domain(d), .. }
                if d.as_str() == "evil.com"
        ));
    }

    #[test]
    fn deny_domains_invalid_input_returns_error() {
        let result = NetworkPolicy::default().deny_domains(["not a domain!"]);
        assert!(result.is_err());
    }

    #[test]
    fn deny_domains_empty_input_is_noop() {
        let before = NetworkPolicy::default();
        let after = before.clone().deny_domains(Vec::<&str>::new()).unwrap();
        assert_eq!(after.rules.len(), before.rules.len());
    }

    #[test]
    fn singular_domain_helpers_match_plural_one_element_form() {
        let plural = NetworkPolicy::default().deny_domains(["evil.com"]).unwrap();
        let singular = NetworkPolicy::default().deny_domain("evil.com").unwrap();
        assert_eq!(plural.rules.len(), singular.rules.len());
        assert!(matches!(
            (&plural.rules[0], &singular.rules[0]),
            (
                Rule { destination: Destination::Domain(a), .. },
                Rule { destination: Destination::Domain(b), .. },
            ) if a == b
        ));
    }

    #[test]
    fn singular_domain_suffix_helper_chains() {
        let policy = NetworkPolicy::default()
            .deny_domain("evil.com")
            .unwrap()
            .deny_domain_suffix(".tracking.example")
            .unwrap();
        // Last call prepends, so the suffix rule sits at index 0.
        assert!(matches!(
            &policy.rules[0].destination,
            Destination::DomainSuffix(_),
        ));
        assert!(matches!(
            &policy.rules[1].destination,
            Destination::Domain(_),
        ));
    }
}
