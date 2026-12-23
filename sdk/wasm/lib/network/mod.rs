//! Browser & Wasm networking engine backed directly by `crates/network` (`core`).
//!
//! Exposes the exact same Rust `NetworkPolicy` evaluator, DNS rebinding filter, HTTP 403 deny
//! synthesizer, TLS SNI parser, HTTP CONNECT / SOCKS4 / SOCKS5 proxy handshake state machine,
//! and HTTP/1.1 + HTTP/2 + WebSocket `SecretsHandler` to `@microsandbox/wasm` on `wasm32`
//! (and Node) so browsers share one implementation with desktop and mobile.

mod dns;
mod policy;
mod proxy;
mod secrets;
mod session;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

pub(crate) use policy::{normalize_domain, violation_action_label};
pub use proxy::WasmProxyHandshake;
pub use secrets::WasmSecretStream;
pub use session::WasmNetworkSession;

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests;
