//! Sans-I/O client handshake state machine for HTTP CONNECT, SOCKS4, and SOCKS5 proxies.
//!
//! Covers TCP `CONNECT` across HTTP CONNECT, SOCKS4/4a, and SOCKS5 as well as RFC 1928
//! SOCKS5 `UDP ASSOCIATE` and UDP datagram framing over any byte stream (including browser
//! Wisp WebSocket tunnels on `wasm32`).

mod http_connect;
mod socks4;
mod socks5;
mod state;
#[cfg(test)]
mod tests;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

pub use socks5::{decode_socks5_udp_datagram, encode_socks5_udp_datagram};
pub use state::{ProxyHandshake, ProxyHandshakeOutcome, ProxyHandshakeTarget};
