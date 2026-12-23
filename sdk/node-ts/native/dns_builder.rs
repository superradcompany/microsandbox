use napi::bindgen_prelude::*;
use napi_derive::napi;

use microsandbox_network::builder::DnsBuilder as RustDnsBuilder;
use microsandbox_network::dns::Nameserver;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// DNS interception configuration produced by `DnsBuilder.build()`.
#[derive(Clone)]
#[napi(object, js_name = "DnsConfig")]
pub struct JsDnsConfig {
    pub rebind_protection: bool,
    /// Nameservers serialized as their parse-roundtrippable string form
    /// (e.g. `"1.1.1.1:53"`, `"dns.google:53"`).
    pub nameservers: Vec<String>,
    /// Per-query timeout in milliseconds. Default: 5000.
    pub query_timeout_ms: u32,
}

/// Fluent builder for DNS interception settings.
#[napi(js_name = "DnsBuilder")]
pub struct JsDnsBuilder {
    inner: Option<RustDnsBuilder>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

#[napi]
impl JsDnsBuilder {
    #[napi(constructor)]
    pub fn new() -> Self {
        Self {
            inner: Some(RustDnsBuilder::new()),
        }
    }

    /// Enable or disable DNS rebinding protection. Default: true.
    #[napi(js_name = "rebindProtection")]
    pub fn rebind_protection(&mut self, enabled: bool) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.rebind_protection(enabled));
        self
    }

    /// Set the upstream nameservers. Replaces any previous set.
    /// Each entry accepts the same forms as Rust: `"1.1.1.1"`,
    /// `"1.1.1.1:53"`, `"dns.google"`, `"dns.google:53"`.
    #[napi]
    pub fn nameservers(&mut self, servers: Vec<String>) -> Result<&Self> {
        let parsed = parse_nameservers(servers)?;
        let prev = self.take_inner();
        self.inner = Some(prev.nameservers(parsed));
        Ok(self)
    }

    /// Set the per-query timeout in milliseconds. Default: 5000.
    #[napi(js_name = "queryTimeoutMs")]
    pub fn query_timeout_ms(&mut self, ms: f64) -> Result<&Self> {
        let ms = crate::numeric::uint32(ms, "ms")?;
        let prev = self.take_inner();
        self.inner = Some(prev.query_timeout_ms(ms as u64));
        Ok(self)
    }

    /// Materialize the accumulated state into a `DnsConfig`.
    #[napi]
    pub fn build(&mut self) -> Result<JsDnsConfig> {
        let b = self
            .inner
            .take()
            .ok_or_else(|| napi::Error::from_reason("DnsBuilder.build() called more than once"))?;
        let cfg = b.build();
        Ok(JsDnsConfig {
            rebind_protection: cfg.rebind_protection,
            nameservers: cfg.nameservers.iter().map(|n| n.to_string()).collect(),
            query_timeout_ms: cfg.query_timeout_ms.try_into().unwrap_or(u32::MAX),
        })
    }
}

impl JsDnsBuilder {
    fn take_inner(&mut self) -> RustDnsBuilder {
        self.inner
            .take()
            .expect("DnsBuilder used after .build() consumed it")
    }

    /// Internal: extract the underlying Rust builder. Used by
    /// `NetworkBuilder.dns()` to route through the core SDK closure.
    #[allow(dead_code)]
    pub(crate) fn take_inner_builder(&mut self) -> Result<RustDnsBuilder> {
        self.inner
            .take()
            .ok_or_else(|| napi::Error::from_reason("DnsBuilder already consumed"))
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Parse upstream nameservers, shared by creation and restore.
pub(crate) fn parse_nameservers(servers: Vec<String>) -> Result<Vec<Nameserver>> {
    servers
        .iter()
        .map(|server| server.parse::<Nameserver>())
        .collect::<std::result::Result<_, _>>()
        .map_err(|e| napi::Error::from_reason(format!("invalid nameserver: {e}")))
}
