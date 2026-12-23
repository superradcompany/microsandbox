//! DNS policy checks, rebinding filtering, and hostname-to-IP cache updates.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use microsandbox_network::policy::Protocol;
use microsandbox_network::shared::ResolvedHostnameFamily;
use microsandbox_network::{is_private_ip, parse_dns_ip_answers};
use serde_json::json;

use super::policy::{domain_permitted_by_policy, ip_explicitly_denied_by_policy, normalize_domain};
use super::session::{DEFAULT_DNS_TTL, WasmNetworkSession};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl WasmNetworkSession {
    /// Check whether a guest DNS query for `name` is allowed by the configured policy.
    pub(super) fn check_dns_name_inner(&self, name: &str) -> bool {
        let normalized = normalize_domain(name);
        if normalized.is_empty() {
            return false;
        }

        if let Ok(ip) = normalized.parse::<IpAddr>() {
            let dst = SocketAddr::new(ip, 443);
            return self
                .policy
                .evaluate_egress(dst, Protocol::Tcp, &self.shared)
                .is_allow();
        }

        domain_permitted_by_policy(&self.policy, &normalized)
    }

    /// Filter JSON-encoded IP strings against rebind/deny rules and cache allowed answers.
    pub(super) fn filter_and_cache_dns_ips_inner(
        &self,
        name: &str,
        ips_json: &str,
    ) -> Result<String, String> {
        let raw_ips: Vec<String> = serde_json::from_str(ips_json)
            .map_err(|err| format!("invalid DNS IP array JSON: {err}"))?;
        let kept = self.filter_and_cache_parsed_ips(
            name,
            raw_ips.iter().filter_map(|s| s.parse::<IpAddr>().ok()),
            DEFAULT_DNS_TTL,
        );
        serde_json::to_string(&kept).map_err(|err| err.to_string())
    }

    /// Parse an RFC 1035 DNS wire response, filter its IP answers, and cache allowed entries.
    pub(super) fn parse_and_filter_dns_response_inner(
        &self,
        name: &str,
        expected_id: u16,
        wire_bytes: &[u8],
    ) -> Result<String, String> {
        let parsed =
            parse_dns_ip_answers(expected_id, wire_bytes).map_err(|err| err.to_string())?;
        let ttl = parsed
            .min_ttl_secs
            .map(|secs| Duration::from_secs(u64::from(secs)))
            .unwrap_or(DEFAULT_DNS_TTL);
        let kept = self.filter_and_cache_parsed_ips(name, parsed.ips, ttl);

        Ok(json!({
            "rcode": parsed.rcode,
            "ips": kept,
        })
        .to_string())
    }

    /// Record a synthetic Wisp handle (`198.18.0.0/15`) for an allowed domain name.
    pub(super) fn cache_synthetic_dns_binding_inner(&self, name: &str, ip: &str) {
        let normalized = normalize_domain(name);
        if normalized.is_empty() || !domain_permitted_by_policy(&self.policy, &normalized) {
            return;
        }

        let Ok(IpAddr::V4(v4)) = ip.parse::<IpAddr>() else {
            return;
        };
        let octets = v4.octets();
        if octets[0] != 198 || (octets[1] != 18 && octets[1] != 19) {
            return;
        }

        self.shared.cache_resolved_hostname(
            &normalized,
            ResolvedHostnameFamily::Ipv4,
            [IpAddr::V4(v4)],
            DEFAULT_DNS_TTL,
        );
    }

    /// Filter resolved IPs against rebind protection and unconditional IP/CIDR/group deny rules,
    /// then record the surviving bindings into [`SharedState`](microsandbox_network::shared::SharedState).
    fn filter_and_cache_parsed_ips(
        &self,
        name: &str,
        ips: impl IntoIterator<Item = IpAddr>,
        ttl: Duration,
    ) -> Vec<String> {
        let normalized_name = normalize_domain(name);
        if normalized_name.is_empty() {
            return Vec::new();
        }

        let mut allowed_v4 = Vec::new();
        let mut allowed_v6 = Vec::new();
        let mut kept = Vec::new();

        for ip in ips {
            if self.rebind_protection && is_private_ip(ip) {
                continue;
            }

            // Reject IPs that match an explicit IP/CIDR/group deny rule (even if the domain is allowed).
            if ip_explicitly_denied_by_policy(&self.policy, ip, &self.shared) {
                continue;
            }

            match ip {
                IpAddr::V4(_) => allowed_v4.push(ip),
                IpAddr::V6(_) => allowed_v6.push(ip),
            }
            kept.push(ip.to_string());
        }

        let effective_ttl = if ttl.is_zero() {
            Duration::from_secs(1)
        } else {
            ttl.min(DEFAULT_DNS_TTL)
        };

        if !allowed_v4.is_empty() {
            self.shared.cache_resolved_hostname(
                &normalized_name,
                ResolvedHostnameFamily::Ipv4,
                allowed_v4,
                effective_ttl,
            );
        }

        if !allowed_v6.is_empty() {
            self.shared.cache_resolved_hostname(
                &normalized_name,
                ResolvedHostnameFamily::Ipv6,
                allowed_v6,
                effective_ttl,
            );
        }

        kept
    }
}
