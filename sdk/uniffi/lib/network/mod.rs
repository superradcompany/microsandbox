//! In-process `SmoltcpNetwork` session exposed over UniFFI for iOS, Android, and desktop.
//!
//! Runs the exact same `crates/network` engine (smoltcp, policies, DNS interception,
//! HTTP CONNECT / SOCKS4 / SOCKS5 proxies, TLS MITM, secret placeholder substitution,
//! and HTTP 403 deny responses) over raw L2 Ethernet frames exchanged with `unkernel`'s
//! `kwnet` device.

mod session;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

pub use session::{NativeNetworkFrameSink, NativeNetworkSession};

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests;
