//! Generic OS credential-store access shared by SDK-managed secrets.

use zeroize::Zeroizing;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Namespaced access to the host OS credential store.
pub(crate) struct KeyringStore<'a> {
    service: &'a str,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl<'a> KeyringStore<'a> {
    /// Creates a credential store under `service`.
    pub(crate) const fn new(service: &'a str) -> Self {
        Self { service }
    }

    /// Stores `value` under `reference`.
    #[cfg(all(
        feature = "keyring",
        any(target_os = "linux", target_os = "macos", target_os = "windows")
    ))]
    pub(crate) fn set(&self, reference: &str, value: &[u8]) -> Result<(), String> {
        let entry = keyring::Entry::new(self.service, reference).map_err(|error| {
            format!("failed to open OS credential store entry for `{reference}`: {error}")
        })?;
        entry
            .set_secret(value)
            .map_err(|error| format!("failed to store OS credential for `{reference}`: {error}"))
    }

    /// Reports that credential storage is unavailable in this build.
    #[cfg(not(all(
        feature = "keyring",
        any(target_os = "linux", target_os = "macos", target_os = "windows")
    )))]
    pub(crate) fn set(&self, reference: &str, _value: &[u8]) -> Result<(), String> {
        Err(self.unavailable_message(reference))
    }

    /// Loads the value stored under `reference`, if present.
    #[cfg(all(
        feature = "keyring",
        any(target_os = "linux", target_os = "macos", target_os = "windows")
    ))]
    pub(crate) fn get(&self, reference: &str) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        let entry = keyring::Entry::new(self.service, reference).map_err(|error| {
            format!("failed to open OS credential store entry for `{reference}`: {error}")
        })?;
        match entry.get_secret() {
            Ok(value) => Ok(Some(Zeroizing::new(value))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(error) => Err(format!(
                "failed to read OS credential for `{reference}`: {error}"
            )),
        }
    }

    /// Reports that credential lookup is unavailable in this build.
    #[cfg(not(all(
        feature = "keyring",
        any(target_os = "linux", target_os = "macos", target_os = "windows")
    )))]
    pub(crate) fn get(&self, reference: &str) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        Err(self.unavailable_message(reference))
    }

    /// Removes the value stored under `reference`.
    #[cfg(all(
        feature = "keyring",
        any(target_os = "linux", target_os = "macos", target_os = "windows")
    ))]
    pub(crate) fn remove(&self, reference: &str) -> Result<(), String> {
        let entry = keyring::Entry::new(self.service, reference).map_err(|error| {
            format!("failed to open OS credential store entry for `{reference}`: {error}")
        })?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(error) => Err(format!(
                "failed to delete OS credential for `{reference}`: {error}"
            )),
        }
    }

    /// Reports that credential removal is unavailable in this build.
    #[cfg(not(all(
        feature = "keyring",
        any(target_os = "linux", target_os = "macos", target_os = "windows")
    )))]
    pub(crate) fn remove(&self, reference: &str) -> Result<(), String> {
        Err(self.unavailable_message(reference))
    }

    #[cfg(not(all(
        feature = "keyring",
        any(target_os = "linux", target_os = "macos", target_os = "windows")
    )))]
    fn unavailable_message(&self, reference: &str) -> String {
        // Keep the namespaced store part of this backend even when credential
        // storage is compiled out; callers use the same type in both builds.
        let _service = self.service;

        #[cfg(not(feature = "keyring"))]
        {
            format!(
                "secure OS credential storage is disabled; enable the `keyring` feature to use it for `{reference}`"
            )
        }

        #[cfg(all(
            feature = "keyring",
            not(any(target_os = "linux", target_os = "macos", target_os = "windows"))
        ))]
        format!("secure OS credential storage is not supported on this platform for `{reference}`")
    }
}
