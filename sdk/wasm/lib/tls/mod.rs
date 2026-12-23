//! Pure-Rust sans-I/O TLS MITM engine for browser and Wasm sandboxes.
//!
//! Uses `rustls` + `rustls-rustcrypto` + `rcgen` + `p256` + `webpki-roots` so browsers
//! get inline TLS interception, per-domain leaf certificates signed by an ephemeral P-256
//! CA, Mozilla root trust validation for upstream servers, and HTTPS secret placeholder
//! substitution through `crates/network`'s [`SecretsHandler`](microsandbox_network::secrets::handler::SecretsHandler)
//! with zero C/asm dependencies.

mod ca;
mod engine;
mod stream;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

pub(crate) use engine::TlsEngine;
pub use stream::WasmTlsMitmStream;

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests;
