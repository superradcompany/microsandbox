//! DNS interception, forwarding, and host resolver implementation.

//--------------------------------------------------------------------------------------------------
// Exports
//--------------------------------------------------------------------------------------------------

#[cfg(feature = "engine")]
pub(crate) mod client;
pub(crate) mod common;
#[cfg(feature = "engine")]
pub(crate) mod forwarder;
#[cfg(feature = "engine")]
pub mod interceptor;
#[cfg(feature = "engine")]
pub(super) mod name_policy;
#[cfg(feature = "engine")]
pub(crate) mod nameserver;
#[cfg(feature = "engine")]
pub(crate) mod proxies;
#[cfg(feature = "engine")]
pub(super) mod response_policy;
#[cfg(all(feature = "engine", windows))]
pub(crate) mod windows_resolver;
#[cfg(feature = "core")]
pub mod wire_codec;
#[cfg(feature = "engine")]
mod wire_names;
