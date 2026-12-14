//! TLS interception: inline MITM for the smoltcp networking stack.
//!
//! All TCP connections terminate at smoltcp. For intercepted ports, the proxy
//! task does TLS MITM by terminating the guest's TLS with a generated
//! per-domain certificate and re-originating a TLS connection to the real
//! server.

#[cfg(feature = "engine")]
pub(crate) mod ca;
#[cfg(feature = "engine")]
pub(crate) mod certgen;
#[cfg(feature = "engine")]
pub(crate) mod host_cas;
#[cfg(feature = "engine")]
pub(crate) mod proxy;
pub(crate) mod sni;
#[cfg(feature = "engine")]
pub mod state;
