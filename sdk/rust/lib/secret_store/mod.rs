//! Host-side secret storage, SDK-managed secret lifecycle, and source resolution.

pub(crate) mod backend;
#[cfg(not(target_arch = "wasm32"))]
mod file;
#[cfg(target_arch = "wasm32")]
#[path = "file_wasm.rs"]
mod file;
mod host;
pub(crate) mod keyring;
#[cfg(feature = "local")]
mod managed;
#[cfg(feature = "local")]
mod managed_refs;
#[cfg(feature = "local")]
mod migrate;
#[cfg(all(feature = "local", feature = "net"))]
mod resolver;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

pub use backend::{SecretStoreMode, SecretStoreSource, SecretStoreStatus};
pub use host::HostSecretStore;
#[cfg(feature = "local")]
#[doc(hidden)]
pub use managed::register_runtime_secret_cleaner;
#[cfg(feature = "local")]
pub use migrate::{
    LegacySecretInventory, SandboxSecretMigration, SecretMigrationOptions, SecretMigrationReport,
    SecretMigrationStatus,
};

#[cfg(feature = "local")]
pub(crate) use backend::SecretStore;
pub(crate) use file::FileSecretStore;
#[cfg(feature = "local")]
pub(crate) use managed::{LocalManagedSecrets, ManagedSecretStore, StagedManagedSecrets};
#[cfg(feature = "local")]
pub(crate) use managed_refs::ManagedSecretRefs;
#[cfg(all(feature = "local", feature = "net"))]
pub(crate) use resolver::LocalSecretResolver;
