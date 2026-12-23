//! Sans-I/O outbound proxy handshake state machine (HTTP CONNECT, SOCKS4, SOCKS5 TCP/UDP).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use microsandbox_network::{
    ProxyHandshake, ProxyHandshakeOutcome, ProxyHandshakeTarget, decode_socks5_udp_datagram,
    encode_socks5_udp_datagram,
};
use serde_json::json;
use wasm_bindgen::prelude::*;

use super::session::WasmNetworkSession;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Active sans-I/O client handshake for HTTP CONNECT, SOCKS4, or SOCKS5 (TCP + UDP) proxies.
#[wasm_bindgen]
pub struct WasmProxyHandshake {
    inner: ProxyHandshake,
    initial: Option<Vec<u8>>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

#[wasm_bindgen]
impl WasmProxyHandshake {
    /// Take the initial client handshake bytes to write to the proxy TCP connection.
    #[wasm_bindgen(js_name = takeInitialBytes)]
    pub fn take_initial_bytes(&mut self) -> Vec<u8> {
        self.initial.take().unwrap_or_default()
    }

    /// Feed bytes received from the proxy and return the next handshake state as JSON:
    /// `{ "status": "need_more" | "send" | "connected", "bytesBase64"?: string }`.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<String, JsValue> {
        self.feed_inner(bytes)
            .map_err(|err| JsValue::from_str(&err))
    }
}

impl WasmProxyHandshake {
    /// Advance the underlying proxy handshake with received bytes and encode the JSON transition.
    pub(super) fn feed_inner(&mut self, bytes: &[u8]) -> Result<String, String> {
        let outcome = self.inner.feed(bytes).map_err(|err| err.to_string())?;
        let payload = match outcome {
            ProxyHandshakeOutcome::NeedMore => json!({ "status": "need_more" }),
            ProxyHandshakeOutcome::Send(out) => json!({
                "status": "send",
                "bytesBase64": BASE64.encode(out),
            }),
            ProxyHandshakeOutcome::Connected { trailing, bound } => {
                let (bound_host, bound_port) = match bound {
                    Some(ProxyHandshakeTarget::Socket(addr)) => {
                        (Some(addr.ip().to_string()), Some(addr.port()))
                    }
                    Some(ProxyHandshakeTarget::Domain { host, port }) => (Some(host), Some(port)),
                    None => (None, None),
                };
                json!({
                    "status": "connected",
                    "bytesBase64": BASE64.encode(trailing),
                    "boundHost": bound_host,
                    "boundPort": bound_port,
                })
            }
        };

        Ok(payload.to_string())
    }
}

impl WasmNetworkSession {
    /// Open a sans-I/O outbound proxy handshake targeting `target_host:target_port`.
    pub(super) fn open_proxy_handshake_inner(
        &self,
        target_host: &str,
        target_port: u16,
    ) -> Result<WasmProxyHandshake, String> {
        let Some(proxy) = self.outbound_proxy.as_ref() else {
            return Err("no outbound proxy is configured".to_owned());
        };

        let target = ProxyHandshakeTarget::from_host_port(target_host, target_port);
        let (inner, initial) = ProxyHandshake::new(proxy, target).map_err(|err| err.to_string())?;
        Ok(WasmProxyHandshake {
            inner,
            initial: Some(initial),
        })
    }

    /// Open a sans-I/O SOCKS5 `UDP ASSOCIATE` handshake over the configured proxy.
    pub(super) fn open_socks5_udp_handshake_inner(&self) -> Result<WasmProxyHandshake, String> {
        let Some(proxy) = self.outbound_proxy.as_ref() else {
            return Err("no outbound proxy is configured".to_owned());
        };

        let (inner, initial) =
            ProxyHandshake::new_socks5_udp_associate(proxy).map_err(|err| err.to_string())?;
        Ok(WasmProxyHandshake {
            inner,
            initial: Some(initial),
        })
    }

    /// Wrap a UDP payload with an RFC 1928 SOCKS5 UDP relay header.
    pub(super) fn encode_socks5_udp_datagram_inner(
        &self,
        host: &str,
        port: u16,
        payload: &[u8],
    ) -> Result<Vec<u8>, String> {
        let target = ProxyHandshakeTarget::from_host_port(host, port);
        encode_socks5_udp_datagram(&target, payload).map_err(|err| err.to_string())
    }

    /// Unwrap an RFC 1928 SOCKS5 UDP relay datagram and return JSON metadata + base64 payload.
    pub(super) fn decode_socks5_udp_datagram_inner(
        &self,
        datagram: &[u8],
    ) -> Result<String, String> {
        let (target, payload) =
            decode_socks5_udp_datagram(datagram).map_err(|err| err.to_string())?;
        let (host, port) = match target {
            ProxyHandshakeTarget::Socket(addr) => (addr.ip().to_string(), addr.port()),
            ProxyHandshakeTarget::Domain { host, port } => (host, port),
        };
        Ok(json!({
            "host": host,
            "port": port,
            "payloadBase64": BASE64.encode(payload),
        })
        .to_string())
    }
}
