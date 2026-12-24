//! Network policy evaluation, SNI extraction checks, and shared domain/action helpers.

use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use microsandbox_network::extract_sni;
use microsandbox_network::http_deny::classify_http_request;
use microsandbox_network::policy::{
    Action, Destination, Direction, EgressDecision, EgressEvaluation, HostnameSource,
    NetworkPolicy, Protocol, matches_cidr, matches_group,
};
use microsandbox_network::shared::SharedState;
use microsandbox_types::SecretViolationAction;
use serde_json::{Value, json};

use super::session::WasmNetworkSession;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Parsed wire protocol string (`"tcp"`, `"udp"`, `"icmp"`, `"icmpv4"`, `"icmpv6"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct WireProtocol(pub(super) Protocol);

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl WasmNetworkSession {
    /// Evaluate an outbound connection and format the JSON decision payload.
    pub(super) fn evaluate_connect_inner(
        &self,
        host: &str,
        port: u16,
        protocol: Protocol,
    ) -> String {
        let decision = self.evaluate_endpoint(host, port, protocol);

        let label = match decision {
            EgressEvaluation::Allow => "allow",
            EgressEvaluation::Deny => "deny",
            EgressEvaluation::DeferUntilHostname => "defer_until_hostname",
        };

        json!({
            "decision": label,
            "httpDenyEnabled": self.shared.http_deny_response_enabled(),
        })
        .to_string()
    }

    /// Extract TLS ClientHello SNI (or HTTP/1.x `Host` header) from `first_flight`
    /// and re-evaluate deferred/strict egress.
    pub(super) fn evaluate_sni_inner(&self, host: &str, port: u16, first_flight: &[u8]) -> String {
        let sni = extract_sni(first_flight);
        let verified_host = if let Some(ref hostname) = sni {
            Some((hostname.clone(), true))
        } else if first_flight.is_empty() {
            return json!({ "decision": "need_more", "sni": Value::Null }).to_string();
        } else if first_flight[0] == 0x16 {
            // Incomplete TLS ClientHello (< 5 bytes or truncated record) needs more bytes.
            let decision = if first_flight.len() < 16 * 1024 {
                "need_more"
            } else {
                "deny"
            };
            return json!({ "decision": decision, "sni": Value::Null }).to_string();
        } else {
            match extract_http_host(first_flight) {
                HttpHostOutcome::NeedMore => {
                    return json!({ "decision": "need_more", "sni": Value::Null }).to_string();
                }
                HttpHostOutcome::NotHttp => None,
                HttpHostOutcome::Host(http_host) => Some((http_host, false)),
            }
        };

        let Some((hostname, is_tls_sni)) = verified_host else {
            return json!({ "decision": "deny", "sni": Value::Null }).to_string();
        };

        let eval = if let Ok(ip) = host.parse::<IpAddr>() {
            let dst = SocketAddr::new(ip, port);
            self.policy.evaluate_egress_with_source(
                dst,
                Protocol::Tcp,
                &self.shared,
                HostnameSource::Sni(&hostname),
            )
        } else if domain_port_decision(
            &self.policy,
            &normalize_domain(&hostname),
            port,
            Protocol::Tcp,
        )
        .action
            == Action::Allow
        {
            EgressEvaluation::Allow
        } else {
            EgressEvaluation::Deny
        };

        let decision = match eval {
            EgressEvaluation::Allow => "allow",
            EgressEvaluation::Deny | EgressEvaluation::DeferUntilHostname => "deny",
        };

        json!({
            "decision": decision,
            "sni": if is_tls_sni { Value::String(hostname) } else { Value::Null },
        })
        .to_string()
    }

    fn evaluate_endpoint(&self, host: &str, port: u16, protocol: Protocol) -> EgressEvaluation {
        if protocol == Protocol::Udp
            && self.block_quic_on_intercept
            && self.is_intercepted_tls_port(port)
        {
            return EgressEvaluation::Deny;
        }

        if let Ok(ip) = host.parse::<IpAddr>() {
            let dst = SocketAddr::new(ip, port);
            if protocol == Protocol::Udp {
                let decision = self
                    .policy
                    .evaluate_cached_egress(dst, Protocol::Udp, &self.shared);
                if decision.action.is_deny() || (self.strict && decision.allowed_by_hostname) {
                    return EgressEvaluation::Deny;
                }
                return EgressEvaluation::Allow;
            }
            if self.strict && protocol == Protocol::Tcp {
                let cached = self
                    .policy
                    .evaluate_cached_egress(dst, Protocol::Tcp, &self.shared);
                if cached.action == Action::Allow && cached.allowed_by_hostname {
                    return EgressEvaluation::DeferUntilHostname;
                }
            }
            return self.policy.evaluate_egress_with_source(
                dst,
                protocol,
                &self.shared,
                HostnameSource::CacheOnly,
            );
        }

        let normalized = normalize_domain(host);
        if normalized.is_empty() {
            return EgressEvaluation::Deny;
        }

        let decision = domain_port_decision(&self.policy, &normalized, port, protocol);
        if decision.action.is_deny() {
            return EgressEvaluation::Deny;
        }
        if self.strict && decision.allowed_by_hostname {
            return match protocol {
                Protocol::Udp => EgressEvaluation::Deny,
                Protocol::Tcp => EgressEvaluation::DeferUntilHostname,
                _ => EgressEvaluation::Allow,
            };
        }
        EgressEvaluation::Allow
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl FromStr for WireProtocol {
    type Err = Infallible;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let proto = match raw.to_ascii_lowercase().as_str() {
            "udp" => Protocol::Udp,
            "icmp" | "icmpv4" => Protocol::Icmpv4,
            "icmpv6" => Protocol::Icmpv6,
            _ => Protocol::Tcp,
        };
        Ok(Self(proto))
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Normalize a hostname or SNI value by trimming whitespace, trailing dots, and lowercasing.
pub(crate) fn normalize_domain(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Map a [`SecretViolationAction`] to its stable JSON wire label.
pub(crate) fn violation_action_label(action: &SecretViolationAction) -> &'static str {
    match action {
        SecretViolationAction::Block => "block",
        SecretViolationAction::BlockAndLog => "block_and_log",
        SecretViolationAction::BlockAndTerminate => "block_and_terminate",
    }
}

/// Return `true` when `domain` equals `suffix` or is a dot-delimited subdomain of `suffix`.
fn domain_matches_suffix(domain: &str, suffix: &str) -> bool {
    domain == suffix
        || (domain.len() > suffix.len()
            && domain.ends_with(suffix)
            && domain.as_bytes()[domain.len() - suffix.len() - 1] == b'.')
}

/// Return `true` when an unconditional (all-ports) IP, CIDR, or group egress rule denies `ip`.
pub(super) fn ip_explicitly_denied_by_policy(
    policy: &NetworkPolicy,
    ip: IpAddr,
    shared: &SharedState,
) -> bool {
    for rule in &policy.rules {
        if !matches!(rule.direction, Direction::Egress | Direction::Any) {
            continue;
        }
        // Only unconditional (all-ports) IP/CIDR/group rules can safely drop a DNS answer
        // before the guest's target port is known.
        if !rule.ports.is_empty() {
            continue;
        }
        let matched = match &rule.destination {
            Destination::Cidr(net) => matches_cidr(net, ip, shared),
            Destination::Group(group) => matches_group(*group, ip, shared),
            Destination::Any | Destination::Domain(_) | Destination::DomainSuffix(_) => false,
        };
        if matched {
            return rule.action == Action::Deny;
        }
    }
    false
}

/// Evaluate whether `normalized` domain matches an egress allow rule or default-allow policy.
pub(super) fn domain_permitted_by_policy(policy: &NetworkPolicy, normalized: &str) -> bool {
    for rule in &policy.rules {
        if !matches!(rule.direction, Direction::Egress | Direction::Any) {
            continue;
        }
        let matched = match &rule.destination {
            Destination::Any => true,
            Destination::Domain(d) => normalized == d.as_str(),
            Destination::DomainSuffix(s) => domain_matches_suffix(normalized, s.as_str()),
            Destination::Cidr(_) | Destination::Group(_) => false,
        };
        if matched {
            return rule.action == Action::Allow;
        }
    }

    policy.default_egress == Action::Allow
}

enum HttpHostOutcome {
    NeedMore,
    NotHttp,
    Host(String),
}

/// Extract the `Host` header hostname from an HTTP/1.x first-flight payload.
fn extract_http_host(first_flight: &[u8]) -> HttpHostOutcome {
    match classify_http_request(first_flight) {
        None => {
            if first_flight.len() < 16 * 1024 {
                HttpHostOutcome::NeedMore
            } else {
                HttpHostOutcome::NotHttp
            }
        }
        Some(false) => HttpHostOutcome::NotHttp,
        Some(true) => {
            let Some(header_end) = first_flight.windows(4).position(|w| w == b"\r\n\r\n") else {
                return if first_flight.len() < 16 * 1024 {
                    HttpHostOutcome::NeedMore
                } else {
                    HttpHostOutcome::NotHttp
                };
            };
            let Ok(head) = std::str::from_utf8(&first_flight[..header_end]) else {
                return HttpHostOutcome::NotHttp;
            };
            for line in head.split("\r\n").skip(1) {
                if let Some((name, raw_val)) = line.split_once(':')
                    && name.trim().eq_ignore_ascii_case("host")
                {
                    let val = raw_val.trim();
                    let host = if val.starts_with('[') {
                        val.split_once(']')
                            .map(|(bracketed, _)| &bracketed[1..])
                            .unwrap_or("")
                    } else {
                        val.split_once(':').map(|(h, _)| h).unwrap_or(val)
                    };
                    let normalized = normalize_domain(host);
                    return if normalized.is_empty() {
                        HttpHostOutcome::NotHttp
                    } else {
                        HttpHostOutcome::Host(normalized)
                    };
                }
            }
            HttpHostOutcome::NotHttp
        }
    }
}

/// Evaluate whether `(normalized, port, protocol)` is permitted by domain-based egress rules
/// and whether admission relied on a hostname-only rule (subject to `strict` enforcement).
fn domain_port_decision(
    policy: &NetworkPolicy,
    normalized: &str,
    port: u16,
    protocol: Protocol,
) -> EgressDecision {
    for rule in &policy.rules {
        if !matches!(rule.direction, Direction::Egress | Direction::Any) {
            continue;
        }
        if !rule.protocols.is_empty() && !rule.protocols.contains(&protocol) {
            continue;
        }
        if !rule.ports.is_empty() && !rule.ports.iter().any(|range| range.contains(port)) {
            continue;
        }
        let (matched, by_hostname) = match &rule.destination {
            Destination::Any => (true, false),
            Destination::Domain(d) => (normalized == d.as_str(), true),
            Destination::DomainSuffix(s) => (domain_matches_suffix(normalized, s.as_str()), true),
            Destination::Cidr(_) | Destination::Group(_) => (false, false),
        };
        if matched {
            return EgressDecision {
                action: rule.action,
                allowed_by_hostname: rule.action == Action::Allow && by_hostname,
            };
        }
    }

    EgressDecision {
        action: policy.default_egress,
        allowed_by_hostname: false,
    }
}
