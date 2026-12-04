//! TLS interception: inline MITM for the smoltcp networking stack.
//!
//! All TCP connections terminate at smoltcp. For intercepted ports, the proxy
//! task does TLS MITM by terminating the guest's TLS with a generated
//! per-domain certificate and re-originating a TLS connection to the real
//! server.

pub(crate) use crate::certificate_authority as ca;
pub(crate) use crate::domain_certificate as certgen;
pub(crate) mod host_cas;
pub(crate) mod proxy;
pub(crate) mod sni;
pub mod state;
