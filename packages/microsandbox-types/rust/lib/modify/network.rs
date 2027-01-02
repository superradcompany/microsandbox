//! Sparse updates to networking settings applied at sandbox start.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use ipnetwork::{Ipv4Network, Ipv6Network};
use microsandbox_types_macros::ConfigPatch;
use serde::{Deserialize, Serialize};

use crate::domain::*;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Sparse updates to [`InterfaceOverrides`]. Omitted fields are preserved.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ConfigPatch)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(default, deny_unknown_fields)]
#[config_patch(target = InterfaceOverrides)]
pub struct NetworkInterfaceModification {
    /// Update `mac`; omission preserves it. Null clears it.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub mac: Option<Option<[u8; 6]>>,
    /// Update `mtu`; omission preserves it. Null clears it.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub mtu: Option<Option<u16>>,
    /// Update `ipv4_address`; omission preserves it. Null clears it.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "ts", ts(type = "string | null"))]
    pub ipv4_address: Option<Option<Ipv4Addr>>,
    /// Update `ipv4_pool`; omission preserves it. Null clears it.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "ts", ts(type = "string | null"))]
    pub ipv4_pool: Option<Option<Ipv4Network>>,
    /// Update `ipv6_address`; omission preserves it. Null clears it.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "ts", ts(type = "string | null"))]
    pub ipv6_address: Option<Option<Ipv6Addr>>,
    /// Update `ipv6_pool`; omission preserves it. Null clears it.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "ts", ts(type = "string | null"))]
    pub ipv6_pool: Option<Option<Ipv6Network>>,
}

/// Sparse updates to [`DnsConfig`]. Omitted fields are preserved.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ConfigPatch)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(default, deny_unknown_fields)]
#[config_patch(target = DnsConfig)]
pub struct DnsModification {
    /// Update `rebind_protection`; omission preserves it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rebind_protection: Option<bool>,
    /// Update `nameservers`; omission preserves it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nameservers: Option<Vec<String>>,
    /// Update `query_timeout_ms`; omission preserves it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub query_timeout_ms: Option<u64>,
}

/// Sparse updates to [`InterceptCaConfig`]. Omitted fields are preserved.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ConfigPatch)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(default, deny_unknown_fields)]
#[config_patch(target = InterceptCaConfig)]
pub struct InterceptCaModification {
    /// Update `cert_path`; omission preserves it. Null clears it.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "ts", ts(type = "string | null"))]
    pub cert_path: Option<Option<PathBuf>>,
    /// Update `key_path`; omission preserves it. Null clears it.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "ts", ts(type = "string | null"))]
    pub key_path: Option<Option<PathBuf>>,
}

/// Sparse updates to [`CertCacheConfig`]. Omitted fields are preserved.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ConfigPatch)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(default, deny_unknown_fields)]
#[config_patch(target = CertCacheConfig)]
pub struct CertCacheModification {
    /// Update `capacity`; omission preserves it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capacity: Option<usize>,
    /// Update `validity_hours`; omission preserves it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validity_hours: Option<u64>,
}

/// Sparse updates to [`TlsConfig`]. Omitted fields are preserved.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(default, deny_unknown_fields)]
pub struct TlsModification {
    /// Update `enabled`; omission preserves it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Update `intercepted_ports`; omission preserves it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub intercepted_ports: Option<Vec<u16>>,
    /// Update `bypass`; omission preserves it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bypass: Option<Vec<String>>,
    /// Update `verify_upstream`; omission preserves it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verify_upstream: Option<bool>,
    /// Update `block_quic_on_intercept`; omission preserves it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_quic_on_intercept: Option<bool>,
    /// Update `upstream_ca_cert`; omission preserves it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_ca_cert: Option<Vec<PathBuf>>,
    /// Update `scoped_upstream_ca_cert`; omission preserves it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scoped_upstream_ca_cert: Option<Vec<ScopedUpstreamCaCert>>,
    /// Update `scoped_verify_upstream`; omission preserves it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scoped_verify_upstream: Option<Vec<ScopedVerifyUpstream>>,
    /// Update `intercept_ca`; omission preserves it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub intercept_ca: Option<InterceptCaModification>,
    /// Update `cache`; omission preserves it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache: Option<CertCacheModification>,
}

/// Sparse updates to [`HttpConfig`]. Omitted fields are preserved.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ConfigPatch)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(default, deny_unknown_fields)]
#[config_patch(target = HttpConfig)]
pub struct HttpModification {
    /// Update `deny_response`; omission preserves it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deny_response: Option<bool>,
    /// Update `deny_message`; omission preserves it. Null clears it.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub deny_message: Option<Option<String>>,
    /// Select the HTTP denial response format.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deny_response_format: Option<HttpDenyResponseFormat>,
    /// Update `network_deny_message`; omission preserves it. Null clears it.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub network_deny_message: Option<Option<String>>,
    /// Update `secret_deny_message`; omission preserves it. Null clears it.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub secret_deny_message: Option<Option<String>>,
}

/// Sparse updates to [`RateLimiterConfig`]. Omitted fields are preserved.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ConfigPatch)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(default, deny_unknown_fields)]
#[config_patch(target = RateLimiterConfig)]
pub struct RateLimitModification {
    /// Update `bandwidth`; omission preserves it. Null clears it.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub bandwidth: Option<Option<TokenBucketConfig>>,
    /// Update `ops`; omission preserves it. Null clears it.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub ops: Option<Option<TokenBucketConfig>>,
}

/// Sparse updates to [`NetworkRateLimiterConfig`]. Omitted fields are preserved.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(default, deny_unknown_fields)]
pub struct NetworkRateLimitModification {
    /// Update `egress`; omission preserves it. Null clears it.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub egress: Option<Option<RateLimitModification>>,
    /// Update `ingress`; omission preserves it. Null clears it.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub ingress: Option<Option<RateLimitModification>>,
}

/// Network policy and settings edits. Omitted fields preserve their saved values.
/// The modification plan reports when each setting takes effect.
/// Full policy replacement excludes other policy edits, but permits settings edits.
/// Otherwise rules are removed first, then prepended, appended, and defaults updated.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(default, deny_unknown_fields)]
pub struct NetworkModification {
    /// Complete replacement; an empty rule list is meaningful.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replace: Option<crate::NetworkPolicy>,
    /// Replace only the rules, preserving unspecified defaults. Empty clears all rules.
    /// Cannot be combined with full replacement or rules_add/rules_prepend/rules_remove edits.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rules_replace: Option<Vec<crate::Rule>>,
    /// Rules to append after existing rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules_add: Vec<crate::Rule>,
    /// Rules to place before existing rules, preserving this list's order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules_prepend: Vec<crate::Rule>,
    /// Remove every structurally matching rule. Missing rules are a no-op.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules_remove: Vec<crate::Rule>,
    /// Default action for unmatched outbound traffic.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_egress: Option<crate::Action>,
    /// Default action for unmatched inbound traffic.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_ingress: Option<crate::Action>,

    /// Update `enabled`; omission preserves the current value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Update `interface`; omission preserves the current value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<NetworkInterfaceModification>,
    /// Update `ports_replace`; omission preserves the current value.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(default, deserialize_with = "deserialize_ports")]
    pub ports_replace: Option<Vec<PublishedPortSpec>>,
    /// Update `ports_add`; omission preserves the current value.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(default, deserialize_with = "deserialize_ports")]
    pub ports_add: Option<Vec<PublishedPortSpec>>,
    /// Update `ports_remove`; omission preserves the current value.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(default, deserialize_with = "deserialize_ports")]
    pub ports_remove: Option<Vec<PublishedPortSpec>>,
    /// Update `dns`; omission preserves the current value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsModification>,
    /// Update `tls`; omission preserves the current value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsModification>,
    /// Update `strict`; omission preserves the current value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strict: Option<bool>,
    /// Update `max_tcp_connections`; omission preserves the current value.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[serde(alias = "max_connections")]
    pub max_tcp_connections: Option<Option<usize>>,
    /// Update `max_inbound_tcp_connections`; omission preserves the current value.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_inbound_tcp_connections: Option<Option<usize>>,
    /// Update `max_udp_connections`; omission preserves the current value.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_udp_connections: Option<Option<usize>>,
    /// Update `tcp_accept_queue_size`; omission preserves the current value.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub tcp_accept_queue_size: Option<Option<u32>>,
    /// Update `rate_limiter`; omission preserves the current value.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub rate_limiter: Option<Option<NetworkRateLimitModification>>,
    /// Update `nat64_prefixes`; omission preserves the current value.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "ts", ts(type = "Array<string> | null"))]
    pub nat64_prefixes: Option<Vec<Ipv6Network>>,
    /// Update `trust_host_cas`; omission preserves the current value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_host_cas: Option<bool>,
    /// Update `http`; omission preserves the current value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http: Option<HttpModification>,
    /// Update `outbound_proxy`; omission preserves the current value.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub outbound_proxy: Option<Option<OutboundProxy>>,
    /// Update `secret_violation_action`; omission preserves the current value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_violation_action: Option<SecretViolationAction>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl TlsModification {
    /// Transform only supplied host paths, preserving omissions and explicit clears.
    pub fn try_map_host_paths<E>(
        &mut self,
        mut map: impl FnMut(&Path) -> Result<PathBuf, E>,
    ) -> Result<(), E> {
        if let Some(ca) = &mut self.intercept_ca {
            for slot in [&mut ca.cert_path, &mut ca.key_path] {
                if let Some(Some(path)) = slot {
                    *path = map(path)?;
                }
            }
        }
        for path in self.upstream_ca_cert.iter_mut().flatten() {
            *path = map(path)?;
        }
        for entry in self.scoped_upstream_ca_cert.iter_mut().flatten() {
            entry.path = map(&entry.path)?;
        }
        Ok(())
    }

    /// Whether no fields were supplied.
    pub fn is_empty(&self) -> bool {
        self.enabled.is_none()
            && self.intercepted_ports.is_none()
            && self.bypass.is_none()
            && self.verify_upstream.is_none()
            && self.block_quic_on_intercept.is_none()
            && self.upstream_ca_cert.is_none()
            && self.scoped_upstream_ca_cert.is_none()
            && self.scoped_verify_upstream.is_none()
            && self
                .intercept_ca
                .as_ref()
                .is_none_or(InterceptCaModification::is_empty)
            && self
                .cache
                .as_ref()
                .is_none_or(CertCacheModification::is_empty)
    }

    /// Set `enabled`.
    pub fn enabled(mut self, value: bool) -> Self {
        self.enabled = Some(value);
        self
    }

    /// Set `intercepted_ports`.
    pub fn intercepted_ports(mut self, value: Vec<u16>) -> Self {
        self.intercepted_ports = Some(value);
        self
    }

    /// Set `bypass`.
    pub fn bypass(mut self, value: Vec<String>) -> Self {
        self.bypass = Some(value);
        self
    }

    /// Set `verify_upstream`.
    pub fn verify_upstream(mut self, value: bool) -> Self {
        self.verify_upstream = Some(value);
        self
    }

    /// Set `block_quic_on_intercept`.
    pub fn block_quic_on_intercept(mut self, value: bool) -> Self {
        self.block_quic_on_intercept = Some(value);
        self
    }

    /// Set `upstream_ca_cert`.
    pub fn upstream_ca_cert(mut self, value: Vec<PathBuf>) -> Self {
        self.upstream_ca_cert = Some(value);
        self
    }

    /// Set `scoped_upstream_ca_cert`.
    pub fn scoped_upstream_ca_cert(mut self, value: Vec<ScopedUpstreamCaCert>) -> Self {
        self.scoped_upstream_ca_cert = Some(value);
        self
    }

    /// Set `scoped_verify_upstream`.
    pub fn scoped_verify_upstream(mut self, value: Vec<ScopedVerifyUpstream>) -> Self {
        self.scoped_verify_upstream = Some(value);
        self
    }

    /// Set `intercept_ca`.
    pub fn intercept_ca(
        mut self,
        configure: impl FnOnce(InterceptCaModification) -> InterceptCaModification,
    ) -> Self {
        let patch = self.intercept_ca.take().unwrap_or_default();
        self.intercept_ca = Some(configure(patch));
        self
    }

    /// Set `cache`.
    pub fn cache(
        mut self,
        configure: impl FnOnce(CertCacheModification) -> CertCacheModification,
    ) -> Self {
        let patch = self.cache.take().unwrap_or_default();
        self.cache = Some(configure(patch));
        self
    }

    /// Apply only the supplied fields.
    pub fn apply_to(&self, target: &mut TlsConfig) {
        if let Some(value) = &self.enabled {
            target.enabled = *value;
        }
        if let Some(value) = &self.intercepted_ports {
            target.intercepted_ports = value.clone();
        }
        if let Some(value) = &self.bypass {
            target.bypass = value.clone();
        }
        if let Some(value) = &self.verify_upstream {
            target.verify_upstream = *value;
        }
        if let Some(value) = &self.block_quic_on_intercept {
            target.block_quic_on_intercept = *value;
        }
        if let Some(value) = &self.upstream_ca_cert {
            target.upstream_ca_cert = value.clone();
        }
        if let Some(value) = &self.scoped_upstream_ca_cert {
            target.scoped_upstream_ca_cert = value.clone();
        }
        if let Some(value) = &self.scoped_verify_upstream {
            target.scoped_verify_upstream = value.clone();
        }
        if let Some(patch) = &self.intercept_ca {
            patch.apply_to(&mut target.intercept_ca);
        }
        if let Some(patch) = &self.cache {
            patch.apply_to(&mut target.cache);
        }
    }
}

impl NetworkRateLimitModification {
    /// Whether no fields were supplied.
    pub fn is_empty(&self) -> bool {
        self.egress
            .as_ref()
            .is_none_or(|value| value.as_ref().is_some_and(RateLimitModification::is_empty))
            && self
                .ingress
                .as_ref()
                .is_none_or(|value| value.as_ref().is_some_and(RateLimitModification::is_empty))
    }

    /// Set `egress`.
    pub fn egress(
        mut self,
        configure: impl FnOnce(RateLimitModification) -> RateLimitModification,
    ) -> Self {
        let patch = self.egress.take().flatten().unwrap_or_default();
        self.egress = Some(Some(configure(patch)));
        self
    }

    /// Clear `egress`.
    pub fn clear_egress(mut self) -> Self {
        self.egress = Some(None);
        self
    }

    /// Set `ingress`.
    pub fn ingress(
        mut self,
        configure: impl FnOnce(RateLimitModification) -> RateLimitModification,
    ) -> Self {
        let patch = self.ingress.take().flatten().unwrap_or_default();
        self.ingress = Some(Some(configure(patch)));
        self
    }

    /// Clear `ingress`.
    pub fn clear_ingress(mut self) -> Self {
        self.ingress = Some(None);
        self
    }

    /// Apply only the supplied fields.
    pub fn apply_to(&self, target: &mut NetworkRateLimiterConfig) {
        if let Some(value) = &self.egress {
            match value {
                Some(patch) if !patch.is_empty() => {
                    patch.apply_to(target.egress.get_or_insert_with(Default::default));
                    if target
                        .egress
                        .as_ref()
                        .is_some_and(|limiter| limiter.bandwidth.is_none() && limiter.ops.is_none())
                    {
                        target.egress = None;
                    }
                }
                Some(_) => {}
                None => target.egress = None,
            }
        }
        if let Some(value) = &self.ingress {
            match value {
                Some(patch) if !patch.is_empty() => {
                    patch.apply_to(target.ingress.get_or_insert_with(Default::default));
                    if target
                        .ingress
                        .as_ref()
                        .is_some_and(|limiter| limiter.bandwidth.is_none() && limiter.ops.is_none())
                    {
                        target.ingress = None;
                    }
                }
                Some(_) => {}
                None => target.ingress = None,
            }
        }
    }
}

impl NetworkModification {
    /// Check edits to settings owned by the host in a multi-tenant deployment.
    pub fn validate_multi_tenant(&self, nat64: &[Ipv6Network]) -> Result<(), &'static str> {
        if self.outbound_proxy.as_ref().is_some_and(Option::is_some) {
            return Err("outbound proxy overrides are unavailable in multi-tenant sandboxes");
        }
        if self.trust_host_cas == Some(true) {
            return Err("host CA sharing is unavailable in multi-tenant sandboxes");
        }
        if self.dns.as_ref().is_some_and(|dns| {
            dns.rebind_protection == Some(false)
                || dns
                    .nameservers
                    .as_ref()
                    .is_some_and(|names| !names.is_empty())
        }) {
            return Err("multi-tenant DNS requires host nameservers and rebind protection");
        }
        if self
            .nat64_prefixes
            .as_ref()
            .is_some_and(|prefixes| prefixes != nat64)
        {
            return Err("the multi-tenant platform policy fixes the NAT64 classification prefixes");
        }
        if self
            .interface
            .as_ref()
            .is_some_and(|interface| !interface.is_empty())
        {
            return Err("interface settings are managed by the host for multi-tenant sandboxes");
        }
        if let Some(tls) = &self.tls
            && (tls.intercept_ca.as_ref().is_some_and(|ca| !ca.is_empty())
                || tls.upstream_ca_cert.is_some()
                || tls.scoped_upstream_ca_cert.is_some())
        {
            return Err("TLS certificate paths are managed by the host for multi-tenant sandboxes");
        }
        Ok(())
    }

    /// Whether neither policy nor settings were supplied.
    pub fn is_empty(&self) -> bool {
        !self.has_policy_changes() && !self.has_settings_changes()
    }

    /// Whether this patch edits policy rules or defaults.
    pub fn has_policy_changes(&self) -> bool {
        self.replace.is_some()
            || self.rules_replace.is_some()
            || !self.rules_add.is_empty()
            || !self.rules_prepend.is_empty()
            || !self.rules_remove.is_empty()
            || self.default_egress.is_some()
            || self.default_ingress.is_some()
    }

    /// Whether this patch edits restart-backed settings.
    pub fn has_settings_changes(&self) -> bool {
        !(self.enabled.is_none()
            && self
                .interface
                .as_ref()
                .is_none_or(NetworkInterfaceModification::is_empty)
            && self.ports_replace.is_none()
            && self.ports_add.is_none()
            && self.ports_remove.is_none()
            && self.dns.as_ref().is_none_or(DnsModification::is_empty)
            && self.tls.as_ref().is_none_or(TlsModification::is_empty)
            && self.strict.is_none()
            && self.max_tcp_connections.is_none()
            && self.max_inbound_tcp_connections.is_none()
            && self.max_udp_connections.is_none()
            && self.tcp_accept_queue_size.is_none()
            && self.rate_limiter.as_ref().is_none_or(|value| {
                value
                    .as_ref()
                    .is_some_and(NetworkRateLimitModification::is_empty)
            })
            && self.nat64_prefixes.is_none()
            && self.trust_host_cas.is_none()
            && self.http.as_ref().is_none_or(HttpModification::is_empty)
            && self.outbound_proxy.is_none()
            && self.secret_violation_action.is_none())
    }

    /// Apply supplied settings without changing policy or individual secret entries.
    pub fn apply_settings(&self, target: &mut NetworkSpec) -> Result<(), crate::TypesError> {
        for port in [&self.ports_replace, &self.ports_add, &self.ports_remove]
            .into_iter()
            .flatten()
            .flatten()
        {
            if port.guest_port == 0 {
                return Err(crate::TypesError::InvalidConfig(
                    "published ports require a nonzero guest port".into(),
                ));
            }
            port.host_bind.parse::<IpAddr>().map_err(|_| {
                crate::TypesError::InvalidConfig(format!(
                    "invalid published-port bind address: {}",
                    port.host_bind
                ))
            })?;
        }
        if self.ports_replace.is_some() && (self.ports_add.is_some() || self.ports_remove.is_some())
        {
            return Err(crate::TypesError::InvalidConfig(
                "port replacement cannot be combined with port additions or removals".into(),
            ));
        }
        if !self.enabled.unwrap_or(target.enabled)
            && [&self.ports_add, &self.ports_replace]
                .into_iter()
                .flatten()
                .any(|ports| !ports.is_empty())
        {
            return Err(crate::TypesError::InvalidConfig(
                "published port additions require networking to be enabled".into(),
            ));
        }
        if let Some(value) = &self.enabled {
            target.enabled = *value;
        }
        if let Some(value) = &self.strict {
            target.strict = *value;
        }
        if let Some(value) = &self.max_tcp_connections {
            target.max_tcp_connections = *value;
        }
        if let Some(value) = &self.max_inbound_tcp_connections {
            target.max_inbound_tcp_connections = *value;
        }
        if let Some(value) = &self.max_udp_connections {
            target.max_udp_connections = *value;
        }
        if let Some(value) = &self.tcp_accept_queue_size {
            target.tcp_accept_queue_size = *value;
        }
        if let Some(value) = &self.nat64_prefixes {
            target.nat64_prefixes = value.clone();
        }
        if let Some(value) = &self.trust_host_cas {
            target.trust_host_cas = *value;
        }
        if let Some(value) = &self.outbound_proxy {
            target.outbound_proxy = value.clone();
        }
        if let Some(patch) = &self.interface
            && !patch.is_empty()
        {
            patch.apply_to(target.interface.get_or_insert_with(Default::default));
        }
        if let Some(patch) = &self.dns
            && !patch.is_empty()
        {
            patch.apply_to(target.dns.get_or_insert_with(Default::default));
        }
        if let Some(patch) = &self.tls
            && !patch.is_empty()
        {
            patch.apply_to(target.tls.get_or_insert_with(Default::default));
        }
        if let Some(patch) = &self.http {
            patch.apply_to(&mut target.http);
        }
        if let Some(value) = &self.rate_limiter {
            match value {
                Some(patch) if !patch.is_empty() => {
                    let limiter = target.rate_limiter.get_or_insert_with(Default::default);
                    patch.apply_to(limiter);
                    if limiter.egress.is_none() && limiter.ingress.is_none() {
                        target.rate_limiter = None;
                    }
                }
                None => target.rate_limiter = None,
                _ => {}
            }
        }
        if let Some(value) = &self.secret_violation_action {
            target
                .secrets
                .get_or_insert_with(Default::default)
                .violation_action = value.clone();
        }
        if let Some(ports) = &self.ports_replace {
            target.ports = ports.clone();
        }
        if let Some(ports) = &self.ports_remove {
            target
                .ports
                .retain(|current| !ports.iter().any(|port| same_port(current, port)));
        }
        if let Some(ports) = &self.ports_add {
            for port in ports {
                if !target.ports.iter().any(|current| same_port(current, port)) {
                    target.ports.push(port.clone());
                }
            }
        }
        Ok(())
    }
}

impl NetworkSpec {
    /// Redacted network settings for comparison, with absent subdocuments expanded
    /// to their effective defaults. Policy and individual secret entries are excluded.
    pub fn settings_view(&self) -> Result<serde_json::Value, serde_json::Error> {
        let mut value = serde_json::to_value(self)?;
        let fields = value.as_object_mut().expect("network settings object");
        fields.remove("policy");
        // Plans and inspect output use public names; saved configs retain legacy keys.
        if let Some(limit) = fields.remove("max_connections") {
            fields.insert("max_tcp_connections".into(), limit);
        }
        for (field, default) in [
            (
                "interface",
                serde_json::to_value(InterfaceOverrides::default())?,
            ),
            ("dns", serde_json::to_value(DnsConfig::default())?),
            ("tls", serde_json::to_value(TlsConfig::default())?),
            (
                "rate_limiter",
                serde_json::to_value(NetworkRateLimiterConfig::default())?,
            ),
            ("secrets", serde_json::to_value(SecretsConfig::default())?),
        ] {
            if value.get(field).is_none() {
                value[field] = default;
            }
        }
        if let Some(secrets) = value
            .get_mut("secrets")
            .and_then(serde_json::Value::as_object_mut)
        {
            secrets.retain(|key, _| key == "violation_action" || key == "passthrough_hosts");
        }
        Ok(value)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Modification inputs share the CLI/SDK loopback and TCP defaults.
fn deserialize_ports<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<PublishedPortSpec>>, D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PortInput {
        host_port: u16,
        guest_port: u16,
        #[serde(default)]
        protocol: PortProtocol,
        #[serde(default = "loopback")]
        host_bind: String,
    }
    fn loopback() -> String {
        "127.0.0.1".into()
    }
    Option::<Vec<PortInput>>::deserialize(deserializer).map(|ports| {
        ports.map(|ports| {
            ports
                .into_iter()
                .map(|port| PublishedPortSpec {
                    host_port: port.host_port,
                    guest_port: port.guest_port,
                    protocol: port.protocol,
                    host_bind: port.host_bind,
                })
                .collect()
        })
    })
}

fn present<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

fn same_port(a: &PublishedPortSpec, b: &PublishedPortSpec) -> bool {
    a.host_port == b.host_port
        && a.guest_port == b.guest_port
        && a.protocol == b.protocol
        && (a.host_bind == b.host_bind
            || matches!(
                (a.host_bind.parse::<IpAddr>(), b.host_bind.parse::<IpAddr>()),
                (Ok(a), Ok(b)) if a == b
            ))
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RateLimiterConfig, TokenBucketConfig};

    fn bucket(size: u64, refill_time_ms: u64) -> TokenBucketConfig {
        TokenBucketConfig {
            size,
            one_time_burst: 0,
            refill_time_ms,
        }
    }

    #[test]
    fn clearing_only_rate_limit_direction_removes_outer_limiter() {
        let mut spec = NetworkSpec {
            rate_limiter: Some(NetworkRateLimiterConfig {
                egress: Some(RateLimiterConfig {
                    bandwidth: Some(bucket(1024, 1000)),
                    ops: None,
                }),
                ingress: None,
            }),
            ..Default::default()
        };

        let patch = NetworkModification {
            rate_limiter: Some(Some(NetworkRateLimitModification::default().clear_egress())),
            ..Default::default()
        };
        patch.apply_settings(&mut spec).unwrap();
        assert!(spec.rate_limiter.is_none());
    }

    #[test]
    fn clearing_last_rate_limit_bucket_removes_outer_limiter() {
        let mut spec = NetworkSpec {
            rate_limiter: Some(NetworkRateLimiterConfig {
                egress: Some(RateLimiterConfig {
                    bandwidth: Some(bucket(1024, 1000)),
                    ops: None,
                }),
                ingress: None,
            }),
            ..Default::default()
        };

        let patch = NetworkModification {
            rate_limiter: Some(Some(
                NetworkRateLimitModification::default().egress(|limit| limit.clear_bandwidth()),
            )),
            ..Default::default()
        };
        patch.apply_settings(&mut spec).unwrap();
        assert!(spec.rate_limiter.is_none());
    }

    #[test]
    fn clearing_one_rate_limit_direction_preserves_other_direction() {
        let ingress = RateLimiterConfig {
            bandwidth: Some(bucket(2048, 1000)),
            ops: None,
        };
        let mut spec = NetworkSpec {
            rate_limiter: Some(NetworkRateLimiterConfig {
                egress: Some(RateLimiterConfig {
                    bandwidth: Some(bucket(1024, 1000)),
                    ops: None,
                }),
                ingress: Some(ingress.clone()),
            }),
            ..Default::default()
        };

        let patch = NetworkModification {
            rate_limiter: Some(Some(NetworkRateLimitModification::default().clear_egress())),
            ..Default::default()
        };
        patch.apply_settings(&mut spec).unwrap();
        assert_eq!(
            spec.rate_limiter,
            Some(NetworkRateLimiterConfig {
                egress: None,
                ingress: Some(ingress),
            })
        );
    }
}
