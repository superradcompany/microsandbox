//! Host-local logs and retained sandbox events.

#[cfg(feature = "runner")]
pub(crate) mod capture;
#[cfg(all(feature = "runner", unix, feature = "net"))]
pub(crate) mod event_recording;
#[cfg(unix)]
#[doc(hidden)]
pub mod event_store;
#[cfg(feature = "runner")]
pub mod exec;
pub mod jsonl;
#[cfg(feature = "runner")]
mod rotate;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

pub use microsandbox_types::SandboxLogLevel as LogLevel;

#[cfg(feature = "runner")]
pub use rotate::RotatingLog;

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::LogLevel;

    #[test]
    fn test_log_level_display_values() {
        assert_eq!(LogLevel::Error.to_string(), "error");
        assert_eq!(LogLevel::Warn.to_string(), "warn");
        assert_eq!(LogLevel::Info.to_string(), "info");
        assert_eq!(LogLevel::Debug.to_string(), "debug");
        assert_eq!(LogLevel::Trace.to_string(), "trace");
    }
}
