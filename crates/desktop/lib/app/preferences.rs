//! Session-local appearance and close preferences.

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Illustrative close behavior selected in Settings.
///
/// The preview records this choice but does not implement background sandbox retention.
pub(crate) enum ClosePref {
    /// Illustrate keeping sandboxes running when the window closes.
    Keep,
    /// Illustrate asking for confirmation before closing.
    Ask,
}
