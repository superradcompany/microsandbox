//! Native modification inputs, conversion, and application.

use std::fmt::Display;
use std::path::{self, Path};
use std::str::FromStr;

use microsandbox::sandbox::NetworkAccessPolicy;
use microsandbox_types::modify::{
    CertCacheModification, DnsModification, HttpModification, InterceptCaModification,
    NetworkInterfaceModification, NetworkModification, NetworkRateLimitModification,
    RateLimitModification, SecretSource, TlsModification,
};
use microsandbox_types::{
    HttpConnectCredentials, OutboundProxy, PublishedPortSpec, ScopedUpstreamCaCert,
    ScopedVerifyUpstream, Socks5Credentials, TokenBucketConfig,
};
use napi::{Error, Result};
use napi_derive::napi;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::network_policy::{NetworkPolicy, NetworkPolicyRule, network_action_to_core};
use crate::numeric;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Network policy edits accepted by `SandboxModifyOptions.network`.
#[napi(object)]
#[derive(Default, Clone)]
pub struct NetworkModifyOptions {
    pub enabled: Option<bool>,
    pub interface: Option<NetworkInterfaceModificationOptions>,
    pub ports_replace: Option<Vec<PublishedPortSpecOptions>>,
    pub ports_add: Option<Vec<PublishedPortSpecOptions>>,
    pub ports_remove: Option<Vec<PublishedPortSpecOptions>>,
    pub dns: Option<DnsModificationOptions>,
    pub tls: Option<TlsModificationOptions>,
    pub strict: Option<bool>,
    pub max_tcp_connections: Option<f64>,
    pub clear_max_tcp_connections: Option<bool>,
    pub max_inbound_tcp_connections: Option<f64>,
    pub clear_max_inbound_tcp_connections: Option<bool>,
    pub max_udp_connections: Option<f64>,
    pub clear_max_udp_connections: Option<bool>,
    pub tcp_accept_queue_size: Option<f64>,
    pub clear_tcp_accept_queue_size: Option<bool>,
    pub rate_limiter: Option<NetworkRateLimitModificationOptions>,
    pub clear_rate_limiter: Option<bool>,
    pub nat64_prefixes: Option<Vec<String>>,
    #[napi(js_name = "trustHostCAs")]
    pub trust_host_cas: Option<bool>,
    pub http: Option<HttpModificationOptions>,
    pub outbound_proxy: Option<NetworkProxyOptions>,
    pub clear_outbound_proxy: Option<bool>,
    pub secret_violation_action: Option<String>,

    pub replace: Option<NetworkPolicy>,
    pub rules_replace: Option<Vec<NetworkPolicyRule>>,
    pub rules_add: Option<Vec<NetworkPolicyRule>>,
    pub rules_prepend: Option<Vec<NetworkPolicyRule>>,
    pub rules_remove: Option<Vec<NetworkPolicyRule>>,
    pub default_egress: Option<String>,
    pub default_ingress: Option<String>,
}

#[napi(object)]
#[derive(Clone)]
pub struct PublishedPortSpecOptions {
    pub host_port: f64,
    pub guest_port: f64,
    pub protocol: Option<String>,
    pub host_bind: Option<String>,
}

#[napi(object)]
#[derive(Clone)]
pub struct TokenBucketConfigOptions {
    pub size: f64,
    pub refill_time_ms: f64,
    pub one_time_burst: f64,
}

#[napi(object)]
#[derive(Clone)]
pub struct ScopedUpstreamCaCertOptions {
    pub pattern: String,
    pub path: String,
}

#[napi(object)]
#[derive(Clone)]
pub struct ScopedVerifyUpstreamOptions {
    pub pattern: String,
    pub verify: bool,
}

#[napi(object)]
#[derive(Clone, Default)]
pub struct NetworkInterfaceModificationOptions {
    pub mac: Option<Vec<f64>>,
    pub clear_mac: Option<bool>,
    pub mtu: Option<f64>,
    pub clear_mtu: Option<bool>,
    pub ipv4_address: Option<String>,
    pub clear_ipv4_address: Option<bool>,
    pub ipv4_pool: Option<String>,
    pub clear_ipv4_pool: Option<bool>,
    pub ipv6_address: Option<String>,
    pub clear_ipv6_address: Option<bool>,
    pub ipv6_pool: Option<String>,
    pub clear_ipv6_pool: Option<bool>,
}

#[napi(object)]
#[derive(Clone, Default)]
pub struct DnsModificationOptions {
    pub rebind_protection: Option<bool>,
    pub nameservers: Option<Vec<String>>,
    pub query_timeout_ms: Option<f64>,
}

#[napi(object)]
#[derive(Clone, Default)]
pub struct InterceptCaModificationOptions {
    pub cert_path: Option<String>,
    pub clear_cert_path: Option<bool>,
    pub key_path: Option<String>,
    pub clear_key_path: Option<bool>,
}

#[napi(object)]
#[derive(Clone, Default)]
pub struct CertCacheModificationOptions {
    pub capacity: Option<f64>,
    pub validity_hours: Option<f64>,
}

#[napi(object)]
#[derive(Clone, Default)]
pub struct TlsModificationOptions {
    pub enabled: Option<bool>,
    pub intercepted_ports: Option<Vec<f64>>,
    pub bypass: Option<Vec<String>>,
    pub verify_upstream: Option<bool>,
    pub block_quic_on_intercept: Option<bool>,
    pub upstream_ca_cert: Option<Vec<String>>,
    pub scoped_upstream_ca_cert: Option<Vec<ScopedUpstreamCaCertOptions>>,
    pub scoped_verify_upstream: Option<Vec<ScopedVerifyUpstreamOptions>>,
    pub intercept_ca: Option<InterceptCaModificationOptions>,
    pub cache: Option<CertCacheModificationOptions>,
}

#[napi(object)]
#[derive(Clone, Default)]
pub struct HttpModificationOptions {
    pub deny_response: Option<bool>,
    pub deny_message: Option<String>,
    pub clear_deny_message: Option<bool>,
    pub deny_response_format: Option<String>,
    pub network_deny_message: Option<String>,
    pub clear_network_deny_message: Option<bool>,
    pub secret_deny_message: Option<String>,
    pub clear_secret_deny_message: Option<bool>,
}

#[napi(object)]
#[derive(Clone, Default)]
pub struct RateLimitModificationOptions {
    pub bandwidth: Option<TokenBucketConfigOptions>,
    pub clear_bandwidth: Option<bool>,
    pub ops: Option<TokenBucketConfigOptions>,
    pub clear_ops: Option<bool>,
}

#[napi(object)]
#[derive(Clone, Default)]
pub struct NetworkRateLimitModificationOptions {
    pub egress: Option<RateLimitModificationOptions>,
    pub clear_egress: Option<bool>,
    pub ingress: Option<RateLimitModificationOptions>,
    pub clear_ingress: Option<bool>,
}

#[napi(object)]
#[derive(Clone)]
pub struct NetworkProxyOptions {
    pub protocol: String,
    pub address: String,
    pub user_id: Option<String>,
    pub credentials: Option<NetworkProxyCredentials>,
}

#[napi(object)]
#[derive(Clone)]
pub struct NetworkProxyCredentials {
    pub username: String,
    pub password: NetworkProxySecretSource,
}

#[napi(object)]
#[derive(Clone)]
pub struct NetworkProxySecretSource {
    pub kind: String,
    pub var: String,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl PublishedPortSpecOptions {
    fn to_core(&self) -> Result<PublishedPortSpec> {
        Ok(PublishedPortSpec {
            host_port: numeric::uint16(self.host_port, "network setting")?,
            guest_port: numeric::uint16(self.guest_port, "network setting")?,
            protocol: self
                .protocol
                .as_deref()
                .map(tagged_setting)
                .transpose()?
                .unwrap_or_default(),
            host_bind: self.host_bind.clone().unwrap_or_else(|| "127.0.0.1".into()),
        })
    }
}

impl TokenBucketConfigOptions {
    fn to_core(&self) -> Result<TokenBucketConfig> {
        Ok(TokenBucketConfig {
            size: numeric::safe_integer(self.size, "network setting")?,
            refill_time_ms: numeric::safe_integer(self.refill_time_ms, "network setting")?,
            one_time_burst: numeric::safe_integer(self.one_time_burst, "network setting")?,
        })
    }
}

impl ScopedUpstreamCaCertOptions {
    fn to_core(&self) -> Result<ScopedUpstreamCaCert> {
        Ok(ScopedUpstreamCaCert {
            pattern: parse_setting(&self.pattern)?,
            path: self.path.clone().into(),
        })
    }
}

impl ScopedVerifyUpstreamOptions {
    fn to_core(&self) -> Result<ScopedVerifyUpstream> {
        Ok(ScopedVerifyUpstream {
            pattern: parse_setting(&self.pattern)?,
            verify: self.verify,
        })
    }
}

impl NetworkInterfaceModificationOptions {
    fn to_core(&self) -> Result<NetworkInterfaceModification> {
        Ok(NetworkInterfaceModification {
            mac: nullable("mac", self.mac.as_ref(), self.clear_mac, |value| {
                parse_mac(value)
            })?,
            mtu: nullable("mtu", self.mtu.as_ref(), self.clear_mtu, |value| {
                numeric::uint16(*value, "network setting")
            })?,
            ipv4_address: nullable(
                "ipv4_address",
                self.ipv4_address.as_ref(),
                self.clear_ipv4_address,
                |value| parse_setting(value),
            )?,
            ipv4_pool: nullable(
                "ipv4_pool",
                self.ipv4_pool.as_ref(),
                self.clear_ipv4_pool,
                |value| parse_setting(value),
            )?,
            ipv6_address: nullable(
                "ipv6_address",
                self.ipv6_address.as_ref(),
                self.clear_ipv6_address,
                |value| parse_setting(value),
            )?,
            ipv6_pool: nullable(
                "ipv6_pool",
                self.ipv6_pool.as_ref(),
                self.clear_ipv6_pool,
                |value| parse_setting(value),
            )?,
        })
    }
}

impl DnsModificationOptions {
    fn to_core(&self) -> Result<DnsModification> {
        Ok(DnsModification {
            rebind_protection: self.rebind_protection,
            nameservers: self.nameservers.clone(),
            query_timeout_ms: self
                .query_timeout_ms
                .map(|value| numeric::safe_integer(value, "network setting"))
                .transpose()?,
        })
    }
}

impl InterceptCaModificationOptions {
    fn to_core(&self) -> Result<InterceptCaModification> {
        Ok(InterceptCaModification {
            cert_path: nullable(
                "cert_path",
                self.cert_path.as_ref(),
                self.clear_cert_path,
                |value| Ok(value.clone().into()),
            )?,
            key_path: nullable(
                "key_path",
                self.key_path.as_ref(),
                self.clear_key_path,
                |value| Ok(value.clone().into()),
            )?,
        })
    }
}

impl CertCacheModificationOptions {
    fn to_core(&self) -> Result<CertCacheModification> {
        Ok(CertCacheModification {
            capacity: self.capacity.map(count).transpose()?,
            validity_hours: self
                .validity_hours
                .map(|value| numeric::safe_integer(value, "network setting"))
                .transpose()?,
        })
    }
}

impl TlsModificationOptions {
    fn to_core(&self) -> Result<TlsModification> {
        Ok(TlsModification {
            enabled: self.enabled,
            intercepted_ports: convert_each(self.intercepted_ports.as_ref(), |value| {
                numeric::uint16(*value, "network setting")
            })?,
            bypass: self.bypass.clone(),
            verify_upstream: self.verify_upstream,
            block_quic_on_intercept: self.block_quic_on_intercept,
            upstream_ca_cert: self
                .upstream_ca_cert
                .as_ref()
                .map(|paths| paths.iter().map(|path| path.clone().into()).collect()),
            scoped_upstream_ca_cert: convert_each(
                self.scoped_upstream_ca_cert.as_ref(),
                ScopedUpstreamCaCertOptions::to_core,
            )?,
            scoped_verify_upstream: convert_each(
                self.scoped_verify_upstream.as_ref(),
                ScopedVerifyUpstreamOptions::to_core,
            )?,
            intercept_ca: self
                .intercept_ca
                .as_ref()
                .map(InterceptCaModificationOptions::to_core)
                .transpose()?,
            cache: self
                .cache
                .as_ref()
                .map(CertCacheModificationOptions::to_core)
                .transpose()?,
        })
    }
}

impl HttpModificationOptions {
    fn to_core(&self) -> Result<HttpModification> {
        Ok(HttpModification {
            deny_response: self.deny_response,
            deny_message: nullable(
                "deny_message",
                self.deny_message.as_ref(),
                self.clear_deny_message,
                |value| Ok(value.clone()),
            )?,
            deny_response_format: self
                .deny_response_format
                .as_deref()
                .map(tagged_setting)
                .transpose()?,
            network_deny_message: nullable(
                "network_deny_message",
                self.network_deny_message.as_ref(),
                self.clear_network_deny_message,
                |value| Ok(value.clone()),
            )?,
            secret_deny_message: nullable(
                "secret_deny_message",
                self.secret_deny_message.as_ref(),
                self.clear_secret_deny_message,
                |value| Ok(value.clone()),
            )?,
        })
    }
}

impl RateLimitModificationOptions {
    fn to_core(&self) -> Result<RateLimitModification> {
        Ok(RateLimitModification {
            bandwidth: nullable(
                "bandwidth",
                self.bandwidth.as_ref(),
                self.clear_bandwidth,
                TokenBucketConfigOptions::to_core,
            )?,
            ops: nullable(
                "ops",
                self.ops.as_ref(),
                self.clear_ops,
                TokenBucketConfigOptions::to_core,
            )?,
        })
    }
}

impl NetworkRateLimitModificationOptions {
    fn to_core(&self) -> Result<NetworkRateLimitModification> {
        Ok(NetworkRateLimitModification {
            egress: nullable(
                "egress",
                self.egress.as_ref(),
                self.clear_egress,
                RateLimitModificationOptions::to_core,
            )?,
            ingress: nullable(
                "ingress",
                self.ingress.as_ref(),
                self.clear_ingress,
                RateLimitModificationOptions::to_core,
            )?,
        })
    }
}

impl NetworkModifyOptions {
    /// Convert Node network modification options into the shared core patch.
    pub(crate) fn to_core(&self) -> Result<NetworkModification> {
        let rules = |values: &[NetworkPolicyRule]| {
            values
                .iter()
                .map(NetworkPolicyRule::to_core)
                .collect::<Result<Vec<_>>>()
        };

        Ok(NetworkModification {
            replace: self
                .replace
                .as_ref()
                .map(|policy| {
                    Ok::<_, Error>(NetworkAccessPolicy {
                        default_egress: network_action_to_core(&policy.default_egress)?,
                        default_ingress: network_action_to_core(&policy.default_ingress)?,
                        rules: rules(&policy.rules)?,
                    })
                })
                .transpose()?,
            rules_replace: self.rules_replace.as_deref().map(rules).transpose()?,
            rules_add: rules(self.rules_add.as_deref().unwrap_or_default())?,
            rules_prepend: rules(self.rules_prepend.as_deref().unwrap_or_default())?,
            rules_remove: rules(self.rules_remove.as_deref().unwrap_or_default())?,
            default_egress: self
                .default_egress
                .as_deref()
                .map(network_action_to_core)
                .transpose()?,
            default_ingress: self
                .default_ingress
                .as_deref()
                .map(network_action_to_core)
                .transpose()?,
            ..self.settings_to_core()?
        })
    }

    /// Anchor relative TLS certificate and key paths against the calling thread's
    /// current working directory before scheduling asynchronous modification work.
    pub(crate) fn capture_local_host_paths(&mut self) -> Result<()> {
        let Some(tls) = self.tls.as_mut() else {
            return Ok(());
        };
        if let Some(paths) = tls.upstream_ca_cert.as_mut() {
            for path in paths {
                capture_host_path(path)?;
            }
        }
        if let Some(entries) = tls.scoped_upstream_ca_cert.as_mut() {
            for entry in entries {
                capture_host_path(&mut entry.path)?;
            }
        }
        if let Some(intercept_ca) = tls.intercept_ca.as_mut() {
            if let Some(cert_path) = intercept_ca.cert_path.as_mut() {
                capture_host_path(cert_path)?;
            }
            if let Some(key_path) = intercept_ca.key_path.as_mut() {
                capture_host_path(key_path)?;
            }
        }
        Ok(())
    }

    /// Convert the restart-backed settings into their shared-contract patch.
    pub(crate) fn settings_to_core(&self) -> Result<NetworkModification> {
        Ok(NetworkModification {
            enabled: self.enabled,
            interface: self
                .interface
                .as_ref()
                .map(NetworkInterfaceModificationOptions::to_core)
                .transpose()?,
            ports_replace: convert_each(
                self.ports_replace.as_ref(),
                PublishedPortSpecOptions::to_core,
            )?,
            ports_add: convert_each(self.ports_add.as_ref(), PublishedPortSpecOptions::to_core)?,
            ports_remove: convert_each(
                self.ports_remove.as_ref(),
                PublishedPortSpecOptions::to_core,
            )?,
            dns: self
                .dns
                .as_ref()
                .map(DnsModificationOptions::to_core)
                .transpose()?,
            tls: self
                .tls
                .as_ref()
                .map(TlsModificationOptions::to_core)
                .transpose()?,
            strict: self.strict,
            max_tcp_connections: nullable(
                "max_tcp_connections",
                self.max_tcp_connections.as_ref(),
                self.clear_max_tcp_connections,
                |value| count(*value),
            )?,
            max_inbound_tcp_connections: nullable(
                "max_inbound_tcp_connections",
                self.max_inbound_tcp_connections.as_ref(),
                self.clear_max_inbound_tcp_connections,
                |value| count(*value),
            )?,
            max_udp_connections: nullable(
                "max_udp_connections",
                self.max_udp_connections.as_ref(),
                self.clear_max_udp_connections,
                |value| count(*value),
            )?,
            tcp_accept_queue_size: nullable(
                "tcp_accept_queue_size",
                self.tcp_accept_queue_size.as_ref(),
                self.clear_tcp_accept_queue_size,
                |value| numeric::uint32(*value, "network setting"),
            )?,
            rate_limiter: nullable(
                "rate_limiter",
                self.rate_limiter.as_ref(),
                self.clear_rate_limiter,
                NetworkRateLimitModificationOptions::to_core,
            )?,
            nat64_prefixes: convert_each(self.nat64_prefixes.as_ref(), |value| {
                tagged_setting(value)
            })?,
            trust_host_cas: self.trust_host_cas,
            http: self
                .http
                .as_ref()
                .map(HttpModificationOptions::to_core)
                .transpose()?,
            outbound_proxy: nullable(
                "outbound_proxy",
                self.outbound_proxy.as_ref(),
                self.clear_outbound_proxy,
                NetworkProxyOptions::to_core,
            )?,
            secret_violation_action: self
                .secret_violation_action
                .as_deref()
                .map(tagged_setting)
                .transpose()?,
            ..Default::default()
        })
    }
}

impl NetworkProxyOptions {
    fn to_core(&self) -> Result<OutboundProxy> {
        if self.protocol != "socks4" && self.user_id.is_some()
            || !matches!(self.protocol.as_str(), "socks5" | "http_connect")
                && self.credentials.is_some()
        {
            return Err(Error::from_reason(
                "proxy options do not match the selected protocol",
            ));
        }

        match self.protocol.as_str() {
            "http_connect" => Ok(OutboundProxy::HttpConnect {
                address: self.address.clone(),
                credentials: self
                    .credentials
                    .as_ref()
                    .map(NetworkProxyCredentials::to_core)
                    .transpose()?
                    .map(|credentials| HttpConnectCredentials {
                        username: credentials.username,
                        password: credentials.password,
                    }),
            }),
            "socks4" => Ok(OutboundProxy::Socks4 {
                address: self.address.clone(),
                user_id: self.user_id.clone(),
            }),
            "socks5" => Ok(OutboundProxy::Socks5 {
                address: self.address.clone(),
                credentials: self
                    .credentials
                    .as_ref()
                    .map(NetworkProxyCredentials::to_core)
                    .transpose()?,
            }),
            _ => Err(Error::from_reason("invalid outbound proxy protocol")),
        }
    }
}

impl NetworkProxyCredentials {
    fn to_core(&self) -> Result<Socks5Credentials> {
        if self.password.kind != "env" {
            return Err(Error::from_reason("unsupported proxy password source"));
        }

        Ok(Socks5Credentials {
            username: self.username.clone(),
            password: SecretSource::Env {
                var: self.password.var.clone(),
            },
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn capture_host_path(raw: &mut String) -> Result<()> {
    if raw.is_empty() || Path::new(raw.as_str()).is_absolute() {
        return Ok(());
    }
    let resolved = path::absolute(raw.as_str())
        .map_err(|error| Error::from_reason(format!("cannot resolve host path {raw}: {error}")))?;
    *raw = resolved
        .to_str()
        .ok_or_else(|| {
            Error::from_reason(format!(
                "cannot encode host path {} as UTF-8",
                resolved.display()
            ))
        })?
        .to_owned();
    Ok(())
}

/// Resolve a value and its clear flag into a sparse update, rejecting both at once.
fn nullable<T, U>(
    name: &str,
    value: Option<&T>,
    clear: Option<bool>,
    convert: impl FnOnce(&T) -> Result<U>,
) -> Result<Option<Option<U>>> {
    if clear != Some(true) {
        return Ok(value.map(convert).transpose()?.map(Some));
    }
    if value.is_some() {
        return Err(Error::from_reason(format!(
            "{name} cannot be set and cleared together"
        )));
    }
    Ok(Some(None))
}

/// Convert every entry of a supplied list, leaving an omitted list omitted.
fn convert_each<T, U>(
    values: Option<&Vec<T>>,
    convert: impl Fn(&T) -> Result<U>,
) -> Result<Option<Vec<U>>> {
    values
        .map(|values| values.iter().map(convert).collect())
        .transpose()
}

/// Parse a network setting from the string form the JS layer accepts.
fn parse_setting<T>(value: &str) -> Result<T>
where
    T: FromStr,
    T::Err: Display,
{
    value
        .parse()
        .map_err(|error| Error::from_reason(format!("invalid network setting: {error}")))
}

/// Deserialize a shared-contract value whose wire form is a bare string.
fn tagged_setting<T: DeserializeOwned>(value: &str) -> Result<T> {
    serde_json::from_value(Value::String(value.to_owned()))
        .map_err(|error| Error::from_reason(error.to_string()))
}

/// Validate a JavaScript number before narrowing it to a connection count.
fn count(value: f64) -> Result<usize> {
    numeric::safe_integer(value, "network setting").map(|value| value as usize)
}

fn parse_mac(values: &[f64]) -> Result<[u8; 6]> {
    let mut mac = [0; 6];
    if values.len() != mac.len() {
        return Err(Error::from_reason("MAC address must contain six bytes"));
    }

    for (target, value) in mac.iter_mut().zip(values) {
        *target = u8::try_from(numeric::safe_integer(*value, "MAC byte")?)
            .map_err(|_| Error::from_reason("MAC byte must be between 0 and 255"))?;
    }

    Ok(mac)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network_policy::{NetworkPolicyDestination, NetworkPolicyPortRange};
    use microsandbox_types::{Destination, DestinationGroup, Direction, Protocol};

    #[test]
    fn typed_network_modifications_preserve_rules_and_reject_invalid_ports() {
        let mut rule = NetworkPolicyRule {
            direction: "egress".into(),
            destination: NetworkPolicyDestination {
                kind: "domainSuffix".into(),
                suffix: Some("my-host.example".into()),
                cidr: None,
                domain: None,
                group: None,
            },
            protocols: vec!["tcp".into()],
            ports: vec![NetworkPolicyPortRange {
                start: 443.0,
                end: 443.0,
            }],
            action: "allow".into(),
        };
        let options = NetworkModifyOptions {
            ports_add: Some(vec![super::PublishedPortSpecOptions {
                host_port: 8080.0,
                guest_port: 80.0,
                protocol: None,
                host_bind: None,
            }]),
            clear_max_tcp_connections: Some(true),
            dns: Some(super::DnsModificationOptions {
                query_timeout_ms: Some(7000.0),
                ..Default::default()
            }),
            rules_add: Some(vec![rule.clone()]),
            default_ingress: Some("deny".into()),
            ..Default::default()
        };
        let patch = options.to_core().unwrap();
        let port = &patch.ports_add.as_ref().unwrap()[0];
        assert_eq!(port.host_bind, "127.0.0.1");
        assert_eq!(port.protocol, microsandbox_types::PortProtocol::Tcp);
        assert_eq!(patch.max_tcp_connections, Some(None));
        assert_eq!(patch.dns.as_ref().unwrap().query_timeout_ms, Some(7000));
        assert!(patch.dns.as_ref().unwrap().nameservers.is_none());
        assert!(patch.max_udp_connections.is_none());
        for value in [-1.0, 1.5, f64::NAN, f64::INFINITY, 4294967296.0] {
            assert!(
                (NetworkModifyOptions {
                    tcp_accept_queue_size: Some(value),
                    ..Default::default()
                })
                .to_core()
                .is_err()
            );
        }

        assert_eq!(
            serde_json::to_value(&patch.rules_add[0]).unwrap(),
            serde_json::json!({
                "direction": "egress", "destination": {"domain_suffix": "my-host.example"},
                "protocols": ["tcp"], "ports": [{"start": 443, "end": 443}], "action": "allow"
            })
        );
        assert_eq!(
            patch.default_ingress,
            Some(microsandbox::sandbox::NetworkAccessAction::Deny)
        );
        assert!(patch.replace.is_none());
        assert!(patch.rules_replace.is_none());
        let clear = (NetworkModifyOptions {
            rules_replace: Some(vec![]),
            ..Default::default()
        })
        .to_core()
        .unwrap();
        assert_eq!(clear.rules_replace, Some(vec![]));
        assert!(clear.default_egress.is_none());
        assert!(clear.default_ingress.is_none());
        assert!(patch.rules_prepend.is_empty());
        assert!(patch.rules_remove.is_empty());

        // Exercise the public JS destination shapes against their core meanings.
        let destination = NetworkPolicyDestination {
            kind: "any".into(),
            cidr: None,
            domain: None,
            suffix: None,
            group: None,
        };
        assert_eq!(destination.to_core().unwrap(), Destination::Any);
        let cidr = NetworkPolicyDestination {
            kind: "cidr".into(),
            cidr: Some("10.0.0.0/8".into()),
            ..destination.clone()
        };
        assert_eq!(
            cidr.to_core().unwrap(),
            Destination::Cidr("10.0.0.0/8".parse().unwrap())
        );
        let domain = NetworkPolicyDestination {
            kind: "domain".into(),
            domain: Some("My-Host.example".into()),
            ..destination.clone()
        };
        assert_eq!(
            domain.to_core().unwrap(),
            Destination::Domain("My-Host.example".into())
        );
        for (name, expected) in [
            ("public", DestinationGroup::Public),
            ("private", DestinationGroup::Private),
            ("loopback", DestinationGroup::Loopback),
            ("link-local", DestinationGroup::LinkLocal),
            ("link_local", DestinationGroup::LinkLocal),
            ("metadata", DestinationGroup::Metadata),
            ("multicast", DestinationGroup::Multicast),
            ("host", DestinationGroup::Host),
        ] {
            let group = NetworkPolicyDestination {
                kind: "group".into(),
                group: Some(name.into()),
                ..destination.clone()
            };
            assert_eq!(group.to_core().unwrap(), Destination::Group(expected));
        }
        for invalid in [
            NetworkPolicyDestination {
                kind: "domain".into(),
                ..destination.clone()
            },
            NetworkPolicyDestination {
                kind: "cidr".into(),
                cidr: Some("invalid".into()),
                ..destination.clone()
            },
            NetworkPolicyDestination {
                kind: "group".into(),
                group: Some("invalid".into()),
                ..destination.clone()
            },
            NetworkPolicyDestination {
                kind: "unknown".into(),
                ..destination
            },
        ] {
            assert!(invalid.to_core().is_err());
        }

        for (direction, expected) in [
            ("egress", Direction::Egress),
            ("ingress", Direction::Ingress),
            ("any", Direction::Any),
        ] {
            rule.direction = direction.into();
            rule.protocols = vec!["tcp".into(), "udp".into(), "icmpv4".into(), "icmpv6".into()];
            rule.action = "deny".into();
            let converted = rule.to_core().unwrap();
            assert_eq!(converted.direction, expected);
            assert_eq!(
                converted.protocols,
                vec![
                    Protocol::Tcp,
                    Protocol::Udp,
                    Protocol::Icmpv4,
                    Protocol::Icmpv6
                ]
            );
            assert_eq!(
                converted.action,
                microsandbox::sandbox::NetworkAccessAction::Deny
            );
        }
        for field in ["direction", "protocol", "action"] {
            let mut invalid = rule.clone();
            match field {
                "direction" => invalid.direction = "invalid".into(),
                "protocol" => invalid.protocols = vec!["invalid".into()],
                _ => invalid.action = "invalid".into(),
            }
            assert!(invalid.to_core().is_err(), "accepted invalid {field}");
        }

        for port in [-1.0, 443.5, 65536.0, 4294967296.0, f64::NAN, f64::INFINITY] {
            rule.ports[0].start = port;
            assert!(rule.to_core().is_err(), "accepted port {port}");
        }
    }

    #[test]
    fn captures_relative_tls_host_paths_before_async_work() {
        let cwd = std::env::current_dir().unwrap();
        let abs = cwd.join("already-absolute.pem").display().to_string();
        let mut options = Some(crate::modify::SandboxModifyOptions {
            network: Some(NetworkModifyOptions {
                tls: Some(TlsModificationOptions {
                    upstream_ca_cert: Some(vec!["certs/upstream.pem".into(), abs.clone()]),
                    scoped_upstream_ca_cert: Some(vec![ScopedUpstreamCaCertOptions {
                        pattern: "*.example.com".into(),
                        path: "certs/scoped.pem".into(),
                    }]),
                    intercept_ca: Some(InterceptCaModificationOptions {
                        cert_path: Some("certs/ca.pem".into()),
                        key_path: Some("certs/ca.key".into()),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        });

        crate::sandbox::capture_modify_host_paths(&mut options, false).unwrap();
        let tls = options
            .as_ref()
            .unwrap()
            .network
            .as_ref()
            .unwrap()
            .tls
            .as_ref()
            .unwrap();
        assert_eq!(
            tls.upstream_ca_cert.as_deref().unwrap()[0],
            "certs/upstream.pem"
        );

        crate::sandbox::capture_modify_host_paths(&mut options, true).unwrap();
        let tls = options
            .as_ref()
            .unwrap()
            .network
            .as_ref()
            .unwrap()
            .tls
            .as_ref()
            .unwrap();
        assert_eq!(
            tls.upstream_ca_cert.as_deref().unwrap(),
            &[cwd.join("certs/upstream.pem").display().to_string(), abs,]
        );
        assert_eq!(
            tls.scoped_upstream_ca_cert.as_deref().unwrap()[0].path,
            cwd.join("certs/scoped.pem").display().to_string()
        );
        let ca = tls.intercept_ca.as_ref().unwrap();
        assert_eq!(
            ca.cert_path.as_deref(),
            Some(cwd.join("certs/ca.pem").display().to_string().as_str())
        );
        assert_eq!(
            ca.key_path.as_deref(),
            Some(cwd.join("certs/ca.key").display().to_string().as_str())
        );
    }
}
