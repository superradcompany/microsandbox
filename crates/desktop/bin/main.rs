//! Microsandbox desktop entry point.

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Start the desktop preview and propagate initialization or event-loop errors.
fn main() -> iced::Result {
    microsandbox_desktop::run()
}
