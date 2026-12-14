//! Captured file sources for explicit downloads to the device.

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Filesystem whose paths must be resolved by the SDK, never against the host.
#[derive(Clone, Debug)]
pub(crate) enum DownloadSource {
    /// A named directory volume.
    Volume(String),
    /// A sandbox filesystem.
    Sandbox(String),
}
