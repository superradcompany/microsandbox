//! Stub file-backed secret store for `wasm32` targets without host filesystem access.

use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use super::backend::SecretNamespace;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Stub file-backed secret store used on `wasm32` targets where host filesystem
/// secret storage is unavailable.
#[derive(Debug, Clone)]
pub(crate) struct FileSecretStore {
    _secrets_dir: PathBuf,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl FileSecretStore {
    /// Construct a file-backed store rooted at `secrets_dir`.
    pub(crate) fn new(secrets_dir: PathBuf) -> Self {
        Self {
            _secrets_dir: secrets_dir,
        }
    }

    /// Report that file-backed secret storage is unavailable on `wasm32`.
    pub(crate) fn set(
        &self,
        _namespace: SecretNamespace,
        reference: &str,
        _value: &[u8],
    ) -> Result<(), String> {
        Err(Self::unavailable_message(reference))
    }

    /// Report that file-backed secret storage is unavailable on `wasm32`.
    #[cfg(any(feature = "local", test))]
    pub(crate) fn set_if_absent(
        &self,
        _namespace: SecretNamespace,
        reference: &str,
        _value: &[u8],
    ) -> Result<bool, String> {
        Err(Self::unavailable_message(reference))
    }

    /// Return `false` on `wasm32` where no host file-backed store exists.
    pub(crate) fn contains(&self, _namespace: SecretNamespace, _reference: &str) -> bool {
        false
    }

    /// Report that file-backed secret storage is unavailable on `wasm32`.
    pub(crate) fn get(
        &self,
        _namespace: SecretNamespace,
        reference: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        Err(Self::unavailable_message(reference))
    }

    /// Report that file-backed secret storage is unavailable on `wasm32`.
    pub(crate) fn remove(
        &self,
        _namespace: SecretNamespace,
        reference: &str,
    ) -> Result<(), String> {
        Err(Self::unavailable_message(reference))
    }

    /// Report that verified private file reads are unavailable on `wasm32`.
    pub(crate) fn read_verified_private_file(
        _dir: &Path,
        filename: &str,
        _max_bytes: usize,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        Err(Self::unavailable_message(filename))
    }

    fn unavailable_message(reference: &str) -> String {
        format!("file-backed secret store is unavailable on wasm32 for `{reference}`")
    }
}
