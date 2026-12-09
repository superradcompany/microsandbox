//! Host-side secret storage, SDK-managed secret lifecycle, and source resolution.

pub(crate) mod backend;
mod file;
mod host;
pub(crate) mod keyring;
#[cfg(feature = "local")]
pub(crate) mod managed;
#[cfg(all(feature = "local", feature = "net"))]
mod resolver;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

pub use host::HostSecretStore;
#[cfg(feature = "local")]
#[doc(hidden)]
pub use managed::register_runtime_secret_cleaner;

#[cfg(feature = "local")]
pub(crate) use backend::SecretStore;
#[cfg(all(feature = "local", feature = "net"))]
pub(crate) use resolver::{resolve_network_config, resolve_secret_source};
