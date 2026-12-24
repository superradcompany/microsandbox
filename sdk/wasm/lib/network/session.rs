//! Stateful browser networking session and concurrent connection slot tracking.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use microsandbox::parse_portable_network_config;
use microsandbox_network::config::ConnectionLimit;
use microsandbox_network::dns::Nameserver;
use microsandbox_network::http_deny::classify_http_request;
use microsandbox_network::policy::NetworkPolicy;
use microsandbox_network::proxy::ResolvedOutboundProxy;
use microsandbox_network::secrets::SecretsConfigExt;
use microsandbox_network::secrets::handle::SecretsHandle;
use microsandbox_network::shared::SharedState;
use microsandbox_network::{RateLimiter, build_dns_query};
use microsandbox_types::NetworkRateLimitDirection;
use serde_json::{Value, json};
use wasm_bindgen::prelude::*;

use crate::tls::{TlsEngine, WasmTlsMitmStream};

use super::policy::WireProtocol;
use super::proxy::WasmProxyHandshake;
use super::secrets::{MapSecretResolver, WasmSecretStream};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Default guest gateway IPv4 used by `unkernel`'s built-in `NetStack`.
const DEFAULT_GATEWAY_IPV4: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);

/// Default DNS cache TTL recorded for browser-resolved hostnames.
pub(super) const DEFAULT_DNS_TTL: Duration = Duration::from_secs(300);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Atomic concurrency tracker enforcing an optional upper bound on active connections.
pub(super) struct ConnectionSlots {
    active: AtomicUsize,
    limit: Option<usize>,
}

/// Stateful browser networking session powered by `crates/network` (`core`).
#[wasm_bindgen]
pub struct WasmNetworkSession {
    pub(super) policy: Arc<NetworkPolicy>,
    pub(super) shared: Arc<SharedState>,
    pub(super) secrets: SecretsHandle,
    pub(super) outbound_proxy: Option<ResolvedOutboundProxy>,
    tls: Option<Arc<TlsEngine>>,
    rate_limiter: Mutex<Option<RateLimiter>>,
    tcp_slots: ConnectionSlots,
    udp_slots: ConnectionSlots,
    dns_nameservers: Vec<(String, u16)>,
    dns_query_timeout_ms: u64,
    pub(super) block_quic_on_intercept: bool,
    pub(super) rebind_protection: bool,
    pub(super) strict: bool,
    has_secrets: bool,
    has_plain_http_secrets: bool,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl ConnectionSlots {
    /// Create a new connection slot counter with an optional concurrent limit.
    pub(super) fn new(limit: Option<usize>) -> Self {
        Self {
            active: AtomicUsize::new(0),
            limit,
        }
    }

    /// Try to acquire one connection slot, returning `false` when the configured limit is reached.
    pub(super) fn acquire(&self) -> bool {
        let Some(limit) = self.limit else {
            self.active.fetch_add(1, Ordering::Relaxed);
            return true;
        };

        let mut current = self.active.load(Ordering::Relaxed);
        loop {
            if current >= limit {
                return false;
            }
            match self.active.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(observed) => current = observed,
            }
        }
    }

    /// Release one previously acquired connection slot without underflowing below zero.
    pub(super) fn release(&self) {
        let _ = self
            .active
            .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |cur| {
                cur.checked_sub(1)
            });
    }
}

#[wasm_bindgen]
impl WasmNetworkSession {
    /// Create a portable Rust network session from a `network` JSON object (or full sandbox spec)
    /// and an optional JSON object of host environment variables for secret/proxy resolution.
    #[wasm_bindgen(constructor)]
    pub fn new(
        network_config_json: &str,
        env_json: Option<String>,
    ) -> Result<WasmNetworkSession, JsValue> {
        Self::from_json(network_config_json, env_json.as_deref())
            .map_err(|err| JsValue::from_str(&err))
    }

    /// Return guest-safe secret placeholder environment entries as JSON `[{ key, value }]`.
    ///
    /// Raw secret values are never exposed to the guest.
    #[wasm_bindgen(js_name = guestSecretEnvJson)]
    pub fn guest_secret_env_json(&self) -> String {
        let snapshot = self.secrets.load();
        let entries: Vec<Value> = snapshot
            .secrets
            .iter()
            .map(|entry| json!({ "key": entry.env_var, "value": entry.placeholder }))
            .collect();
        Value::Array(entries).to_string()
    }

    /// Return the configured outbound proxy endpoint (`{ kind, host, port }`) if set.
    #[wasm_bindgen(js_name = outboundProxyJson)]
    pub fn outbound_proxy_json(&self) -> Option<String> {
        let proxy = self.outbound_proxy.as_ref()?;
        let (kind, addr) = match proxy {
            ResolvedOutboundProxy::HttpConnect { address, .. } => ("httpConnect", *address),
            ResolvedOutboundProxy::Socks4 { address, .. } => ("socks4", *address),
            ResolvedOutboundProxy::Socks5 { address, .. } => ("socks5", *address),
        };

        Some(
            json!({
                "kind": kind,
                "host": addr.ip().to_string(),
                "port": addr.port(),
            })
            .to_string(),
        )
    }

    /// Return `true` when any secret placeholder enforcement rule is configured.
    #[wasm_bindgen(js_name = hasSecrets)]
    pub fn has_secrets(&self) -> bool {
        self.has_secrets
    }

    /// Return `true` when at least one secret opts into plain-HTTP substitution.
    #[wasm_bindgen(js_name = hasPlainHttpSecrets)]
    pub fn has_plain_http_secrets(&self) -> bool {
        self.has_plain_http_secrets
    }

    /// Return `true` when HTTP 403 policy denial responses are enabled.
    #[wasm_bindgen(js_name = httpDenyResponseEnabled)]
    pub fn http_deny_response_enabled(&self) -> bool {
        self.shared.http_deny_response_enabled()
    }

    /// Return the ephemeral TLS MITM CA certificate in PEM format when TLS interception is active.
    #[wasm_bindgen(js_name = caCertPem)]
    pub fn ca_cert_pem(&self) -> Option<String> {
        self.tls.as_ref().map(|tls| tls.ca_cert_pem().to_owned())
    }

    /// Return `true` when TLS interception is enabled and `port` is an intercepted TLS port.
    #[wasm_bindgen(js_name = isInterceptedTlsPort)]
    pub fn is_intercepted_tls_port(&self, port: u16) -> bool {
        self.tls
            .as_ref()
            .is_some_and(|tls| tls.is_intercepted_port(port))
    }

    /// Return `true` when `(sni, port)` should undergo inline pure-Rust TLS MITM.
    #[wasm_bindgen(js_name = shouldInterceptTls)]
    pub fn should_intercept_tls(&self, sni: Option<String>, port: u16) -> bool {
        self.tls
            .as_ref()
            .is_some_and(|tls| tls.should_intercept(sni.as_deref(), port))
    }

    /// Open a sans-I/O pure-Rust TLS MITM stream for `(sni, ip, port)` using live secrets state.
    #[wasm_bindgen(js_name = openTlsMitmStream)]
    pub fn open_tls_mitm_stream(
        &self,
        sni: &str,
        ip: &str,
        _port: u16,
    ) -> Result<WasmTlsMitmStream, JsValue> {
        self.open_tls_mitm_stream_inner(sni, ip)
            .map_err(|err| JsValue::from_str(&err))
    }

    /// Rotate the real value of a configured secret for future guest connections.
    #[wasm_bindgen(js_name = rotateSecret)]
    pub fn rotate_secret(&self, name: &str, value: &str) -> Result<(), JsValue> {
        self.secrets
            .rotate_value(name, value.to_owned())
            .map_err(|err| JsValue::from_str(&err.to_string()))
    }

    /// Remove a configured secret so future guest connections stop substituting it.
    #[wasm_bindgen(js_name = removeSecret)]
    pub fn remove_secret(&self, name: &str) {
        self.secrets.remove(name);
    }

    /// Replace the allowed host list for an existing secret (JSON array of host patterns).
    #[wasm_bindgen(js_name = setSecretAllowedHosts)]
    pub fn set_secret_allowed_hosts(&self, name: &str, hosts_json: &str) -> Result<(), JsValue> {
        let hosts: Vec<String> = serde_json::from_str(hosts_json)
            .map_err(|err| JsValue::from_str(&format!("invalid hosts JSON array: {err}")))?;
        self.secrets
            .set_allowed_hosts(name, &hosts)
            .map_err(|err| JsValue::from_str(&err.to_string()))
    }

    /// Acquire one concurrent TCP connection slot against `maxTcpConnections`.
    #[wasm_bindgen(js_name = acquireTcpSlot)]
    pub fn acquire_tcp_slot(&self) -> bool {
        self.tcp_slots.acquire()
    }

    /// Release one previously acquired TCP connection slot.
    #[wasm_bindgen(js_name = releaseTcpSlot)]
    pub fn release_tcp_slot(&self) {
        self.tcp_slots.release();
    }

    /// Acquire one concurrent UDP session slot against `maxUdpConnections`.
    #[wasm_bindgen(js_name = acquireUdpSlot)]
    pub fn acquire_udp_slot(&self) -> bool {
        self.udp_slots.acquire()
    }

    /// Release one previously acquired UDP session slot.
    #[wasm_bindgen(js_name = releaseUdpSlot)]
    pub fn release_udp_slot(&self) {
        self.udp_slots.release();
    }

    /// Check and consume `bytes` + `ops` tokens from the configured rate limiter at `now_ms`.
    #[wasm_bindgen(js_name = checkRateLimit)]
    pub fn check_rate_limit(&self, direction: &str, bytes: u32, ops: u32, now_ms: f64) -> bool {
        let dir = if direction.eq_ignore_ascii_case("ingress") {
            NetworkRateLimitDirection::Ingress
        } else {
            NetworkRateLimitDirection::Egress
        };
        let ts_ms = if now_ms.is_finite() && now_ms >= 0.0 {
            now_ms as u64
        } else {
            0
        };
        let Ok(mut guard) = self.rate_limiter.lock() else {
            return false;
        };

        match guard.as_mut() {
            Some(limiter) => limiter.try_consume(dir, u64::from(bytes), u64::from(ops), ts_ms),
            None => true,
        }
    }

    /// Return pinned DNS resolver configuration (`{ nameservers: [{ host, port }], queryTimeoutMs }`).
    #[wasm_bindgen(js_name = dnsConfigJson)]
    pub fn dns_config_json(&self) -> String {
        let servers: Vec<Value> = self
            .dns_nameservers
            .iter()
            .map(|(host, port)| json!({ "host": host, "port": port }))
            .collect();
        json!({
            "nameservers": servers,
            "queryTimeoutMs": self.dns_query_timeout_ms,
        })
        .to_string()
    }

    /// Encode a standard RFC 1035 DNS query packet (`qtype`: `1` for `A`, `28` for `AAAA`).
    #[wasm_bindgen(js_name = buildDnsQuery)]
    pub fn build_dns_query(&self, id: u16, name: &str, qtype: u16) -> Result<Vec<u8>, JsValue> {
        build_dns_query(id, name, qtype).map_err(|err| JsValue::from_str(&err.to_string()))
    }

    /// Parse an RFC 1035 DNS response, apply rebind protection + IP deny rules, cache bindings,
    /// and return JSON `{ "rcode": number, "ips": string[] }`.
    #[wasm_bindgen(js_name = parseAndFilterDnsResponse)]
    pub fn parse_and_filter_dns_response(
        &self,
        name: &str,
        expected_id: u16,
        wire_bytes: &[u8],
    ) -> Result<String, JsValue> {
        self.parse_and_filter_dns_response_inner(name, expected_id, wire_bytes)
            .map_err(|err| JsValue::from_str(&err))
    }

    /// Open a sans-I/O SOCKS5 `UDP ASSOCIATE` handshake over the configured SOCKS5 proxy.
    #[wasm_bindgen(js_name = openSocks5UdpHandshake)]
    pub fn open_socks5_udp_handshake(&self) -> Result<WasmProxyHandshake, JsValue> {
        self.open_socks5_udp_handshake_inner()
            .map_err(|err| JsValue::from_str(&err))
    }

    /// Wrap a UDP payload with an RFC 1928 SOCKS5 UDP relay header targeting `(host, port)`.
    #[wasm_bindgen(js_name = encodeSocks5UdpDatagram)]
    pub fn encode_socks5_udp_datagram(
        &self,
        host: &str,
        port: u16,
        payload: &[u8],
    ) -> Result<Vec<u8>, JsValue> {
        self.encode_socks5_udp_datagram_inner(host, port, payload)
            .map_err(|err| JsValue::from_str(&err))
    }

    /// Unwrap an RFC 1928 SOCKS5 UDP relay datagram and return JSON `{ host, port, payloadBase64 }`.
    #[wasm_bindgen(js_name = decodeSocks5UdpDatagram)]
    pub fn decode_socks5_udp_datagram(&self, datagram: &[u8]) -> Result<String, JsValue> {
        self.decode_socks5_udp_datagram_inner(datagram)
            .map_err(|err| JsValue::from_str(&err))
    }

    /// Check whether a guest DNS query for `name` is allowed by the configured policy.
    #[wasm_bindgen(js_name = checkDnsName)]
    pub fn check_dns_name(&self, name: &str) -> bool {
        self.check_dns_name_inner(name)
    }

    /// Filter resolved IP addresses against DNS rebind protection and explicit IP/CIDR/group
    /// policy rules, cache allowed bindings in `SharedState`, and return the allowed JSON IP list.
    #[wasm_bindgen(js_name = filterAndCacheDnsIps)]
    pub fn filter_and_cache_dns_ips(&self, name: &str, ips_json: &str) -> Result<String, JsValue> {
        self.filter_and_cache_dns_ips_inner(name, ips_json)
            .map_err(|err| JsValue::from_str(&err))
    }

    /// Record a synthetic Wisp handle (`198.18.0.0/15`) for a policy-approved domain name so
    /// downstream policy and secret-substitution checks observe the hostname binding.
    #[wasm_bindgen(js_name = cacheSyntheticDnsBinding)]
    pub fn cache_synthetic_dns_binding(&self, name: &str, ip: &str) {
        self.cache_synthetic_dns_binding_inner(name, ip);
    }

    /// Evaluate an outbound TCP or UDP connection against the Rust `NetworkPolicy`.
    ///
    /// Returns JSON `{ "decision": "allow" | "deny" | "defer_until_hostname", "httpDenyEnabled": bool }`.
    #[wasm_bindgen(js_name = evaluateConnect)]
    pub fn evaluate_connect(&self, host: &str, port: u16, protocol: &str) -> String {
        let Ok(WireProtocol(proto)) = protocol.parse();
        self.evaluate_connect_inner(host, port, proto)
    }

    /// Extract TLS ClientHello SNI from `first_flight` and re-evaluate deferred/strict egress.
    ///
    /// Returns JSON `{ "decision": "allow" | "deny" | "need_more", "sni": string | null }`.
    #[wasm_bindgen(js_name = evaluateSni)]
    pub fn evaluate_sni(&self, host: &str, port: u16, first_flight: &[u8]) -> String {
        self.evaluate_sni_inner(host, port, first_flight)
    }

    /// Build a Rust-rendered HTTP/1.1 `403 Forbidden` response when `first_flight` is HTTP/1.x.
    ///
    /// Returns `None` if more bytes are needed or `first_flight` is not HTTP/1.x.
    #[wasm_bindgen(js_name = buildHttpDenyResponse)]
    pub fn build_http_deny_response(&self, first_flight: &[u8], host: &str) -> Option<Vec<u8>> {
        if !self.shared.http_deny_response_enabled() {
            return None;
        }
        match classify_http_request(first_flight) {
            Some(true) => Some(self.shared.network_denial_response(host)),
            _ => None,
        }
    }

    /// Open a sans-I/O outbound proxy handshake (HTTP CONNECT, SOCKS4, or SOCKS5) to `target_host:target_port`.
    #[wasm_bindgen(js_name = openProxyHandshake)]
    pub fn open_proxy_handshake(
        &self,
        target_host: &str,
        target_port: u16,
    ) -> Result<WasmProxyHandshake, JsValue> {
        self.open_proxy_handshake_inner(target_host, target_port)
            .map_err(|err| JsValue::from_str(&err))
    }

    /// Open a per-connection secret placeholder substitution and violation stream.
    #[wasm_bindgen(js_name = openSecretStream)]
    pub fn open_secret_stream(
        &self,
        host: &str,
        ip: &str,
        port: u16,
    ) -> Result<WasmSecretStream, JsValue> {
        self.open_secret_stream_inner(host, ip, port)
            .map_err(|err| JsValue::from_str(&err))
    }
}

impl WasmNetworkSession {
    /// Parse a portable network config JSON document and initialize session state.
    pub(super) fn from_json(
        network_config_json: &str,
        env_json: Option<&str>,
    ) -> Result<Self, String> {
        let raw: Value = serde_json::from_str(network_config_json)
            .map_err(|err| format!("invalid network config JSON: {err}"))?;
        let env: HashMap<String, String> = match env_json {
            Some(raw_env) if !raw_env.trim().is_empty() => serde_json::from_str(raw_env)
                .map_err(|err| format!("invalid network env JSON: {err}"))?,
            _ => HashMap::new(),
        };

        let config = parse_portable_network_config(&raw).map_err(|err| err.to_string())?;
        let resolved = config
            .resolve(&MapSecretResolver { env })
            .map_err(|err| err.to_string())?;
        let cfg = resolved.config();

        let shared = Arc::new(SharedState::new(1));
        shared.set_gateway_ips(Some(DEFAULT_GATEWAY_IPV4), None);
        shared.set_http_config(cfg.http.clone());
        if !cfg.nat64_prefixes.is_empty() {
            shared.set_nat64_prefixes(cfg.nat64_prefixes.clone());
        }

        let has_secrets = !cfg.secrets.secrets.is_empty();
        let has_plain_http_secrets = cfg.secrets.has_plain_http_candidates();
        let secrets = SecretsHandle::new(cfg.secrets.clone());
        let policy = Arc::new(cfg.policy.clone());
        let outbound_proxy = resolved.outbound_proxy().cloned();

        let extra_ca_pems = extract_inline_upstream_ca_pems(&raw);
        let tls = if cfg.tls.enabled {
            Some(Arc::new(TlsEngine::new(cfg.tls.clone(), &extra_ca_pems)?))
        } else {
            None
        };

        let rate_limiter = cfg.rate_limiter.as_ref().map(RateLimiter::new);
        let tcp_slots = ConnectionSlots::new(connection_limit_max(cfg.max_tcp_connections));
        let udp_slots = ConnectionSlots::new(connection_limit_max(cfg.max_udp_connections));

        let dns_nameservers = cfg
            .dns
            .nameservers
            .iter()
            .map(|ns| match ns {
                Nameserver::Addr(addr) => (addr.ip().to_string(), addr.port()),
                Nameserver::Host { host, port } => (host.clone(), *port),
            })
            .collect();

        Ok(Self {
            policy,
            shared,
            secrets,
            outbound_proxy,
            tls,
            rate_limiter: Mutex::new(rate_limiter),
            tcp_slots,
            udp_slots,
            dns_nameservers,
            dns_query_timeout_ms: cfg.dns.query_timeout_ms,
            block_quic_on_intercept: cfg.tls.enabled && cfg.tls.block_quic_on_intercept,
            rebind_protection: cfg.dns.rebind_protection,
            strict: cfg.strict,
            has_secrets,
            has_plain_http_secrets,
        })
    }

    fn open_tls_mitm_stream_inner(&self, sni: &str, ip: &str) -> Result<WasmTlsMitmStream, String> {
        let Some(tls) = self.tls.as_ref() else {
            return Err("TLS interception is not enabled for this session".to_owned());
        };
        let guest_ip = ip
            .parse::<IpAddr>()
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let snapshot = self.secrets.load();
        tls.open_stream(sni, guest_ip, &snapshot, Arc::clone(&self.shared))
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn connection_limit_max(limit: Option<ConnectionLimit>) -> Option<usize> {
    match limit {
        Some(ConnectionLimit::Limited(max)) => Some(max.get()),
        Some(ConnectionLimit::Unlimited) | None => None,
    }
}

/// Extract inline PEM strings from `tls.upstreamCaPems` / `tls.upstream_ca_pems` in the raw spec.
fn extract_inline_upstream_ca_pems(raw: &Value) -> Vec<String> {
    let net = raw.get("network").filter(|v| v.is_object()).unwrap_or(raw);
    let Some(tls) = net.get("tls").and_then(Value::as_object) else {
        return Vec::new();
    };
    let Some(list) = tls
        .get("upstreamCaPems")
        .or_else(|| tls.get("upstream_ca_pems"))
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };

    list.iter()
        .filter_map(Value::as_str)
        .map(ToOwned::to_owned)
        .collect()
}
