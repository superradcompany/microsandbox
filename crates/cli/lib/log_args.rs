//! Shared CLI verbosity flags for `msb` and its hidden runtime subcommands.

use clap::Args;
use microsandbox_runtime::logging::{JsonStderr, LogLevel, runtime_subscriber, tracing_filter};
use tracing_subscriber::prelude::*;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Mutually-exclusive tracing verbosity flags.
#[derive(Debug, Clone, Default, Args)]
pub struct LogArgs {
    /// Show error-level diagnostic logs.
    #[arg(long, global = true, conflicts_with_all = ["warn", "info", "debug", "trace"])]
    pub error: bool,

    /// Show warning and error diagnostic logs.
    #[arg(long, global = true, conflicts_with_all = ["error", "info", "debug", "trace"])]
    pub warn: bool,

    /// Show info, warning, and error diagnostic logs.
    #[arg(long, global = true, conflicts_with_all = ["error", "warn", "debug", "trace"])]
    pub info: bool,

    /// Show debug and higher diagnostic logs.
    #[arg(long, global = true, conflicts_with_all = ["error", "warn", "info", "trace"])]
    pub debug: bool,

    /// Show all diagnostic logs (most verbose).
    #[arg(long, global = true, conflicts_with_all = ["error", "warn", "info", "debug"])]
    pub trace: bool,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl LogArgs {
    /// Return the selected log level, if any.
    pub const fn selected_level(&self) -> Option<LogLevel> {
        if self.error {
            Some(LogLevel::Error)
        } else if self.warn {
            Some(LogLevel::Warn)
        } else if self.info {
            Some(LogLevel::Info)
        } else if self.debug {
            Some(LogLevel::Debug)
        } else if self.trace {
            Some(LogLevel::Trace)
        } else {
            None
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Install terminal tracing if a verbosity level was selected.
pub fn init_tracing(log_level: Option<LogLevel>, ansi: bool) {
    if let Some(level) = log_level {
        tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_env_filter(tracing_filter(level))
            .with_ansi(ansi)
            .init();
    }
}

/// Send plain diagnostics and framed JSON through the same stderr pipe.
pub fn init_runtime_tracing(log_level: Option<LogLevel>) {
    if let Some(level) = log_level {
        runtime_subscriber(level, std::io::stderr, || JsonStderr).init();
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::Duration;

    use clap::{Parser, Subcommand};
    use tempfile::NamedTempFile;
    use valuable::Valuable;

    use super::*;

    #[test]
    fn machine_formatter_preserves_typed_fields_and_plain_text() {
        let text = NamedTempFile::new().unwrap();
        let json = NamedTempFile::new().unwrap();
        let subscriber = runtime_subscriber(
            LogLevel::Debug,
            text.reopen().unwrap(),
            json.reopen().unwrap(),
        );

        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(
                target: "runtime_test",
                code = 7,
                elapsed_us = Duration::from_micros(123).as_micros() as u64,
                delta = -5_i64,
                label = "123",
                "guest started\nnext line"
            );
            tracing::debug!(target: "oci_client", "must not copy this value");
            tracing::trace!("below the configured level");
        });

        let plain = fs::read_to_string(text.path()).unwrap();
        let json = fs::read_to_string(json.path()).unwrap();
        assert_eq!(plain.lines().count(), 2);
        assert_eq!(json.lines().count(), 1);
        assert!(
            plain.ends_with(
                "INFO runtime_test: guest started\nnext line code=7 elapsed_us=123 delta=-5 label=\"123\"\n"
            ),
            "{plain}"
        );
        let row: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(row["timestamp"].is_string());
        assert_eq!(row["level"], "INFO");
        assert_eq!(row["target"], "runtime_test");
        assert_eq!(row["fields"]["code"], 7);
        assert_eq!(row["fields"]["elapsed_us"], 123);
        assert_eq!(row["fields"]["delta"], -5);
        assert_eq!(row["fields"]["label"], "123");
        assert_eq!(row["fields"]["message"], "guest started\nnext line");
    }

    #[test]
    fn nested_event_fields_remain_objects() {
        #[derive(Valuable)]
        struct Destination {
            host: &'static str,
            port: u16,
        }

        let json = NamedTempFile::new().unwrap();
        let subscriber = runtime_subscriber(LogLevel::Info, std::io::sink, json.reopen().unwrap());
        let destination = Destination {
            host: "example.com",
            port: 443,
        };

        tracing::subscriber::with_default(subscriber, || {
            let _span = tracing::info_span!("request", id = 1).entered();
            tracing::info!(destination = destination.as_value(), "connected");
        });

        let row: serde_json::Value = serde_json::from_reader(json.reopen().unwrap()).unwrap();
        assert_eq!(
            row["fields"]["destination"],
            serde_json::json!({
                "host": "example.com",
                "port": 443,
            })
        );
        assert!(row.get("span").is_none());
        assert!(row.get("spans").is_none());
    }

    #[derive(Debug, Parser)]
    struct TestCli {
        #[command(flatten)]
        logs: LogArgs,

        #[command(subcommand)]
        command: TestCommand,
    }

    #[derive(Debug, Subcommand)]
    enum TestCommand {
        Machine,
        Run,
    }

    #[test]
    fn test_global_log_flag_after_subcommand() {
        let cli = TestCli::parse_from(["msb", "run", "--debug"]);
        assert_eq!(cli.logs.selected_level(), Some(LogLevel::Debug));
    }

    #[test]
    fn test_no_log_flag_means_silent() {
        let cli = TestCli::parse_from(["msb", "machine"]);
        assert_eq!(cli.logs.selected_level(), None);
    }

    #[test]
    fn test_log_flags_conflict() {
        let err = TestCli::try_parse_from(["msb", "--info", "--debug", "machine"]).unwrap_err();
        let rendered = err.to_string();
        assert!(rendered.contains("--debug"));
        assert!(rendered.contains("--info"));
    }
}
