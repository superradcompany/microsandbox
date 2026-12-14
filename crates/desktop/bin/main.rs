//! Microsandbox desktop entry point.

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Start the single-instance desktop and propagate initialization or event-loop errors.
fn main() -> anyhow::Result<()> {
    microsandbox_desktop::run()
}
