//! Host networking implementation linked into the `msb` runtime.

//--------------------------------------------------------------------------------------------------
// Exports
//--------------------------------------------------------------------------------------------------

pub(crate) mod addr;
pub mod dns;
pub mod http_deny;
pub mod icmp;
pub mod netstack;
pub mod network;
pub(crate) mod policy;
pub(crate) mod policy_event;
pub mod ports;
pub(crate) mod secrets;
pub(crate) mod strict_denial;
pub mod tcp;
pub mod tls;
pub mod udp;
