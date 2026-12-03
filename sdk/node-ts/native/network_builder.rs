use std::net::IpAddr;

use microsandbox_types::MAX_DNS_EXPIRY_GRACE_SECS;
use napi::bindgen_prelude::*;
use napi_derive::napi;
use std::str::FromStr;

use microsandbox_network::builder::NetworkBuilder as RustNetworkBuilder;
use microsandbox_network::policy::NetworkPolicy as RustNetworkPolicy;

use crate::dns_builder::JsDnsBuilder;
use crate::http_builder::JsHttpBuilder;
use crate::interface_overrides_builder::JsInterfaceOverridesBuilder;
use crate::network_policy_builder::JsNetworkPolicyBuilder;
use crate::rate_limiter_builder::{JsNetworkRateLimiterBuilder, RateLimiterValues};
use crate::secret_builder::{JsSecretBuilder, parse_violation_action};
use crate::tls_builder::JsTlsBuilder;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Fluent builder for sandbox network configuration.
#[napi(js_name = "NetworkBuilder")]
pub struct JsNetworkBuilder {
    inner: Option<RustNetworkBuilder>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

#[napi]
impl JsNetworkBuilder {
    #[napi(constructor)]
    pub fn new() -> Self {
        Self {
            inner: Some(RustNetworkBuilder::new()),
        }
    }

    /// Enable or disable networking.
    #[napi]
    pub fn enabled(&mut self, enabled: bool) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.enabled(enabled));
        self
    }

    /// Publish a TCP port.
    #[napi]
    pub fn port(&mut self, host_port: f64, guest_port: f64) -> Result<&Self> {
        let host_port = crate::numeric::uint32(host_port, "host_port")?;
        let guest_port = crate::numeric::uint32(guest_port, "guest_port")?;
        let h = u16::try_from(host_port)
            .map_err(|_| napi::Error::from_reason("host port out of range"))?;
        let g = u16::try_from(guest_port)
            .map_err(|_| napi::Error::from_reason("guest port out of range"))?;
        let prev = self.take_inner();
        self.inner = Some(prev.port(h, g));
        Ok(self)
    }

    /// Publish a TCP port on a specific host bind address.
    #[napi(js_name = "portBind")]
    pub fn port_bind(&mut self, bind: String, host_port: f64, guest_port: f64) -> Result<&Self> {
        let host_port = crate::numeric::uint32(host_port, "host_port")?;
        let guest_port = crate::numeric::uint32(guest_port, "guest_port")?;
        let bind = parse_bind_addr(&bind)?;
        let h = u16::try_from(host_port)
            .map_err(|_| napi::Error::from_reason("host port out of range"))?;
        let g = u16::try_from(guest_port)
            .map_err(|_| napi::Error::from_reason("guest port out of range"))?;
        let prev = self.take_inner();
        self.inner = Some(prev.port_bind(bind, h, g));
        Ok(self)
    }

    /// Publish a UDP port.
    #[napi(js_name = "portUdp")]
    pub fn port_udp(&mut self, host_port: f64, guest_port: f64) -> Result<&Self> {
        let host_port = crate::numeric::uint32(host_port, "host_port")?;
        let guest_port = crate::numeric::uint32(guest_port, "guest_port")?;
        let h = u16::try_from(host_port)
            .map_err(|_| napi::Error::from_reason("host port out of range"))?;
        let g = u16::try_from(guest_port)
            .map_err(|_| napi::Error::from_reason("guest port out of range"))?;
        let prev = self.take_inner();
        self.inner = Some(prev.port_udp(h, g));
        Ok(self)
    }

    /// Publish a UDP port on a specific host bind address.
    #[napi(js_name = "portUdpBind")]
    pub fn port_udp_bind(
        &mut self,
        bind: String,
        host_port: f64,
        guest_port: f64,
    ) -> Result<&Self> {
        let host_port = crate::numeric::uint32(host_port, "host_port")?;
        let guest_port = crate::numeric::uint32(guest_port, "guest_port")?;
        let bind = parse_bind_addr(&bind)?;
        let h = u16::try_from(host_port)
            .map_err(|_| napi::Error::from_reason("host port out of range"))?;
        let g = u16::try_from(guest_port)
            .map_err(|_| napi::Error::from_reason("guest port out of range"))?;
        let prev = self.take_inner();
        self.inner = Some(prev.port_udp_bind(bind, h, g));
        Ok(self)
    }

    /// Set a policy. Construct via the JS-side `NetworkPolicy.fromProfiles()`
    /// / `.allowAll()` / `.none()` factories or build a
    /// custom one and pass it through `JSON.stringify`-friendly JSON. Here
    /// we accept the canonical serialized form (a JSON string) to avoid
    /// re-modeling the rule schema across the FFI; Phase 7 reconciles.
    #[napi(js_name = "policyJson")]
    pub fn policy_json(&mut self, json: String) -> Result<&Self> {
        let policy: RustNetworkPolicy = serde_json::from_str(&json)
            .map_err(|e| napi::Error::from_reason(format!("invalid policy JSON: {e}")))?;
        let prev = self.take_inner();
        self.inner = Some(prev.policy(policy));
        Ok(self)
    }

    /// Set a policy from a `NetworkPolicyBuilder`. Equivalent to
    /// calling `builder.build()` and passing the result through
    /// `.policy()`, but skips the JSON round-trip.
    #[napi(js_name = "policyFromBuilder")]
    pub fn policy_from_builder(&mut self, builder: &JsNetworkPolicyBuilder) -> Result<&Self> {
        let policy = builder.build_rust_policy()?;
        let prev = self.take_inner();
        self.inner = Some(prev.policy(policy));
        Ok(self)
    }

    /// Configure DNS interception via a callback. The callback receives
    /// a fresh `DnsBuilder`; chain setters on it and return.
    #[napi]
    pub fn dns(
        &mut self,
        env: &Env,
        configure: Function<ClassInstance<JsDnsBuilder>, ClassInstance<JsDnsBuilder>>,
    ) -> Result<&Self> {
        let initial = JsDnsBuilder::new().into_instance(env)?;
        let mut returned = configure.call(initial)?;
        let dns_builder = returned.take_inner_builder()?;
        let prev = self.take_inner();
        self.inner = Some(prev.dns(|_default| dns_builder));
        Ok(self)
    }

    /// Configure TLS interception via a callback.
    #[napi]
    pub fn tls(
        &mut self,
        env: &Env,
        configure: Function<ClassInstance<JsTlsBuilder>, ClassInstance<JsTlsBuilder>>,
    ) -> Result<&Self> {
        let initial = JsTlsBuilder::new().into_instance(env)?;
        let mut returned = configure.call(initial)?;
        let tls_builder = returned.take_inner_builder()?;
        let prev = self.take_inner();
        self.inner = Some(prev.tls(|_default| tls_builder));
        Ok(self)
    }

    /// Add a secret via a callback.
    #[napi]
    pub fn secret(
        &mut self,
        env: &Env,
        configure: Function<ClassInstance<JsSecretBuilder>, ClassInstance<JsSecretBuilder>>,
    ) -> Result<&Self> {
        let initial = JsSecretBuilder::new().into_instance(env)?;
        let mut returned = configure.call(initial)?;
        let entry = returned.take_built()?;
        let prev = self.take_inner();
        self.inner = Some(
            prev.secret_entry(entry)
                .tls_overlay(|tls| tls.enabled(true)),
        );
        Ok(self)
    }

    /// 4-arg shorthand: add a secret with explicit placeholder.
    #[napi(js_name = "secretEnv")]
    pub fn secret_env(
        &mut self,
        env_var: String,
        value: String,
        placeholder: String,
        allowed_host: String,
    ) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(
            prev.secret_env(env_var, value, placeholder, allowed_host)
                .tls_overlay(|tls| tls.enabled(true)),
        );
        self
    }

    /// Add a secret using the same generated placeholder as SandboxBuilder.
    /// Enables TLS interception while preserving existing TLS settings.
    #[napi(js_name = "secretEnvSimple")]
    pub fn secret_env_simple(
        &mut self,
        env_var: String,
        value: String,
        allowed_host: String,
    ) -> &Self {
        let prev = self.take_inner();
        // SecretBuilder owns placeholder generation; never use the secret as guest data.
        self.inner = Some(
            prev.secret(|secret| secret.env(env_var).value(value).allow(allowed_host))
                .tls_overlay(|tls| tls.enabled(true)),
        );
        self
    }

    /// Set per-NIC overrides (MAC / MTU / IPv4 / IPv6) for the guest
    /// interface. The closure receives a fresh `InterfaceOverridesBuilder`.
    #[napi]
    pub fn interface(
        &mut self,
        env: &Env,
        configure: Function<
            ClassInstance<JsInterfaceOverridesBuilder>,
            ClassInstance<JsInterfaceOverridesBuilder>,
        >,
    ) -> Result<&Self> {
        let initial = JsInterfaceOverridesBuilder::new().into_instance(env)?;
        let mut returned = configure.call(initial)?;
        let overrides = returned.take_built()?;
        let prev = self.take_inner();
        self.inner = Some(prev.interface(overrides));
        Ok(self)
    }

    /// Configure the default blocking action for secret placeholders.
    #[napi(js_name = "secretViolationAction")]
    pub fn secret_violation_action(&mut self, action: String) -> Result<&Self> {
        let action = parse_violation_action(&action)?;
        let prev = self.take_inner();
        self.inner = Some(prev.secret_violation_action(action));
        Ok(self)
    }

    /// @deprecated Use maxTcpConnections instead.
    #[allow(deprecated)]
    #[napi(js_name = "maxConnections")]
    pub fn max_connections(&mut self, max: f64) -> Result<&Self> {
        let max = crate::numeric::safe_integer(max, "max")?;
        let prev = self.take_inner();
        self.inner = Some(prev.max_connections(max as usize));
        Ok(self)
    }

    /// Set the TCP connection cap; zero selects unlimited.
    #[napi(js_name = "maxTcpConnections")]
    pub fn max_tcp_connections(&mut self, max: f64) -> Result<&Self> {
        let max = crate::numeric::safe_integer(max, "max")?;
        let prev = self.take_inner();
        self.inner = Some(prev.max_tcp_connections(max as usize));
        Ok(self)
    }

    /// Set the UDP session cap; zero selects unlimited. Defaults to unlimited for single-tenant and 1024 for multi-tenant.
    #[napi(js_name = "maxUdpConnections")]
    pub fn max_udp_connections(&mut self, max: f64) -> Result<&Self> {
        let max = crate::numeric::safe_integer(max, "max")?;
        let prev = self.take_inner();
        self.inner = Some(prev.max_udp_connections(max as usize));
        Ok(self)
    }

    /// Set the active inbound TCP cap; zero is unlimited. Omitted uses the runtime default.
    #[napi(js_name = "maxInboundTcpConnections")]
    pub fn max_inbound_tcp_connections(&mut self, value: f64) -> Result<&Self> {
        let value = crate::numeric::safe_integer(value, "maxInboundTcpConnections")?;
        let prev = self.take_inner();
        self.inner = Some(prev.max_inbound_tcp_connections(value as usize));
        Ok(self)
    }

    /// Set the accept-queue depth for published TCP port listeners, 1..=2147483647. Defaults to
    /// 1024; the host kernel clamps it to its own somaxconn.
    #[napi(js_name = "tcpAcceptQueueSize")]
    pub fn tcp_accept_queue_size(&mut self, size: f64) -> Result<&Self> {
        let size = accept_queue_size(size).map_err(napi::Error::from_reason)?;
        let prev = self.take_inner();
        self.inner = Some(prev.tcp_accept_queue_size(size));
        Ok(self)
    }

    /// Set DNS revalidation grace in seconds, 0..=3600. Strict mode always disables grace.
    #[napi(js_name = "dnsExpiryGraceSecs")]
    pub fn dns_expiry_grace_secs(&mut self, value: f64) -> Result<&Self> {
        let secs = crate::numeric::safe_integer(value, "dnsExpiryGraceSecs")?;
        if secs > MAX_DNS_EXPIRY_GRACE_SECS {
            return Err(napi::Error::from_reason(format!(
                "dnsExpiryGraceSecs must be between 0 and {MAX_DNS_EXPIRY_GRACE_SECS}"
            )));
        }

        let previous = self.take_inner();
        self.inner = Some(previous.dns_expiry_grace_secs(secs));
        Ok(self)
    }

    /// Require hostname-based policy allows to use inspectable application authority.
    #[napi]
    pub fn strict(&mut self, enabled: bool) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.strict(enabled));
        self
    }

    /// Set the IPv4 pool used for per-sandbox /30 guest subnets.
    #[napi(js_name = "ipv4Pool")]
    pub fn ipv4_pool(&mut self, pool: String) -> Result<&Self> {
        let parsed = ipnetwork::Ipv4Network::from_str(&pool)
            .map_err(|e| napi::Error::from_reason(format!("invalid IPv4 pool `{pool}`: {e}")))?;
        let prev = self.take_inner();
        self.inner = Some(prev.ipv4_pool(parsed));
        Ok(self)
    }

    /// Set the IPv6 pool used for per-sandbox /64 guest prefixes.
    #[napi(js_name = "ipv6Pool")]
    pub fn ipv6_pool(&mut self, pool: String) -> Result<&Self> {
        let parsed = ipnetwork::Ipv6Network::from_str(&pool)
            .map_err(|e| napi::Error::from_reason(format!("invalid IPv6 pool `{pool}`: {e}")))?;
        let prev = self.take_inner();
        self.inner = Some(prev.ipv6_pool(parsed));
        Ok(self)
    }

    /// Add a NAT64 /96 prefix for policy classification.
    #[napi(js_name = "nat64Prefix")]
    pub fn nat64_prefix(&mut self, prefix: String) -> Result<&Self> {
        let parsed = ipnetwork::Ipv6Network::from_str(&prefix).map_err(|e| {
            napi::Error::from_reason(format!("invalid NAT64 prefix `{prefix}`: {e}"))
        })?;
        let prev = self.take_inner();
        self.inner = Some(prev.nat64_prefix(parsed));
        Ok(self)
    }

    /// Trust the host's root CAs inside the guest. Default: false.
    #[napi(js_name = "trustHostCAs")]
    pub fn trust_host_cas(&mut self, enabled: bool) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.trust_host_cas(enabled));
        self
    }

    /// Configure HTTP denial responses via a callback.
    #[napi]
    pub fn http(
        &mut self,
        env: &Env,
        configure: Function<ClassInstance<JsHttpBuilder>, ClassInstance<JsHttpBuilder>>,
    ) -> Result<&Self> {
        let initial = JsHttpBuilder::new().into_instance(env)?;
        let returned = configure.call(initial)?;
        if let Some(enabled) = returned.response {
            let prev = self.take_inner();
            self.inner = Some(prev.http(|h| h.deny_response(enabled)));
        }
        if let Some(format) = returned.format {
            let prev = self.take_inner();
            self.inner = Some(prev.http(|h| h.deny_response_format(format)));
        }
        if let Some(message) = returned.message.clone() {
            let prev = self.take_inner();
            self.inner = Some(prev.http(|h| h.deny_message(message)));
        }
        if let Some(message) = returned.network_message.clone() {
            let prev = self.take_inner();
            self.inner = Some(prev.http(|h| h.network_deny_message(message)));
        }
        if let Some(message) = returned.secret_message.clone() {
            let prev = self.take_inner();
            self.inner = Some(prev.http(|h| h.secret_deny_message(message)));
        }
        Ok(self)
    }

    /// Configure local egress and ingress rate limits. Applies on the next
    /// sandbox start.
    ///
    /// ```js
    /// .rateLimiter((r) => r
    ///   .egress((r) => r
    ///     .bandwidth(1_048_576, 1_000)
    ///     .ops(1_000, 1_000)))
    /// ```
    #[napi(js_name = "rateLimiter")]
    pub fn rate_limiter(
        &mut self,
        env: &Env,
        configure: Function<
            ClassInstance<JsNetworkRateLimiterBuilder>,
            ClassInstance<JsNetworkRateLimiterBuilder>,
        >,
    ) -> Result<&Self> {
        let initial = JsNetworkRateLimiterBuilder::new().into_instance(env)?;
        let returned = configure.call(initial)?;
        let prev = self.take_inner();
        self.inner = Some(prev.rate_limiter(|mut r| {
            if let Some(ref limiter) = returned.egress {
                r = r.egress(|direction| apply_rate_limiter(direction, limiter));
            }
            if let Some(ref limiter) = returned.ingress {
                r = r.ingress(|direction| apply_rate_limiter(direction, limiter));
            }
            r
        }));
        Ok(self)
    }

    /// Snapshot the accumulated configuration as a JSON string. The TS
    /// layer parses + key-remaps to camelCase before returning to the
    /// caller.
    #[napi(js_name = "buildJson")]
    pub fn build_json(&self) -> Result<String> {
        let cloned = self
            .inner
            .as_ref()
            .ok_or_else(|| napi::Error::from_reason("NetworkBuilder already consumed"))?
            .clone();
        let cfg = cloned.build().map_err(|e| {
            napi::Error::from_reason(format!("[InvalidConfig] network builder: {e}"))
        })?;
        serde_json::to_string(&cfg)
            .map_err(|e| napi::Error::from_reason(format!("network config serialize: {e}")))
    }
}

impl JsNetworkBuilder {
    pub(crate) fn from_inner(inner: RustNetworkBuilder) -> Self {
        Self { inner: Some(inner) }
    }

    fn take_inner(&mut self) -> RustNetworkBuilder {
        self.inner
            .take()
            .expect("NetworkBuilder used after consumption")
    }

    /// Internal: extract the underlying Rust builder. Used by
    /// `SandboxBuilder.network()` to route through the core SDK closure.
    #[allow(dead_code)]
    pub(crate) fn take_inner_builder(&mut self) -> Result<RustNetworkBuilder> {
        self.inner
            .take()
            .ok_or_else(|| napi::Error::from_reason("NetworkBuilder already consumed"))
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn parse_bind_addr(bind: &str) -> Result<IpAddr> {
    bind.parse::<IpAddr>()
        .map_err(|_| napi::Error::from_reason(format!("invalid bind address: {bind}")))
}

/// Accept only a whole JS number in `1..=i32::MAX`. N-API's `u32` conversion wraps and truncates,
/// so `2 ** 32 + 1`, `-(2 ** 32) + 1` and `1.5` would otherwise all silently become 1.
/// Kept free of N-API symbols so standalone Rust tests can call it.
pub(crate) fn accept_queue_size(value: f64) -> std::result::Result<u32, String> {
    if value.fract() == 0.0 && (1.0..=f64::from(i32::MAX)).contains(&value) {
        Ok(value as u32)
    } else {
        Err(format!(
            "tcpAcceptQueueSize must be an integer from 1 to {}, got {value}",
            i32::MAX
        ))
    }
}

/// Apply the values a JS callback accumulated on a `RateLimiterBuilder`
/// to the Rust builder. Validation happens in `NetworkBuilder.build()`.
fn apply_rate_limiter(
    mut r: microsandbox_network::builder::RateLimiterBuilder,
    js: &RateLimiterValues,
) -> microsandbox_network::builder::RateLimiterBuilder {
    if let Some((size_bytes, refill_time_ms)) = js.bandwidth {
        r = r.bandwidth(size_bytes, std::time::Duration::from_millis(refill_time_ms));
    }
    if let Some(burst) = js.bandwidth_burst {
        r = r.bandwidth_burst(burst);
    }
    if let Some((count, refill_time_ms)) = js.ops {
        r = r.ops(count, std::time::Duration::from_millis(refill_time_ms));
    }
    if let Some(burst) = js.ops_burst {
        r = r.ops_burst(burst);
    }
    r
}
