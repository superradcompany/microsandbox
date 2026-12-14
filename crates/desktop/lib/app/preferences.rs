//! Session-local appearance preferences.

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Session appearance preference; System follows operating-system theme changes.
pub(crate) enum Appearance {
    /// Use the light palette.
    Light,
    /// Use the pitch-black dark palette.
    Dark,
    /// Follow the most recently reported system appearance.
    System,
}
