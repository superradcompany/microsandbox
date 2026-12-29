//! Host networking implementation linked into the `msb` runtime.

//--------------------------------------------------------------------------------------------------
// Exports
//--------------------------------------------------------------------------------------------------

pub(crate) mod addr;
pub mod dns;
pub mod http_deny;
#[cfg(feature = "engine")]
pub mod icmp;
pub mod netstack;
#[cfg(feature = "engine")]
pub mod network;
pub(crate) mod policy;
pub(crate) mod policy_event;
#[cfg(feature = "engine")]
pub mod ports;
pub mod rate_limit;
pub(crate) mod secrets;
#[cfg(feature = "engine")]
pub mod tcp;
pub mod tls;
#[cfg(feature = "engine")]
pub mod udp;
