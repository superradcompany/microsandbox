//! Built-in retention defaults and the private launcher environment handoff.

use std::env;
use std::io;
use std::num::NonZeroU64;
use std::time::Duration;

/// Launcher-owned environment setting for the runtime's journal budget.
pub const MAX_BYTES_ENV: &str = "MSB_INTERNAL_EVENT_MAX_BYTES";
/// Launcher-owned environment setting for the runtime's journal retention age.
pub const MAX_AGE_ENV: &str = "MSB_INTERNAL_EVENT_MAX_AGE";

/// Smallest configurable budget for a home, including space for journal metadata.
pub const MIN_EVENT_BUDGET_BYTES: u64 = 128 * 1024;

/// Effective journal retention policy.
#[derive(Clone, Copy)]
pub struct EventRetention {
    /// Retain closed segments at most this long, unless space is needed sooner.
    pub max_age: Duration,
    /// Maximum accounted bytes per local home.
    pub max_bytes: NonZeroU64,
}

impl Default for EventRetention {
    fn default() -> Self {
        Self {
            max_age: Duration::from_secs(7 * 24 * 60 * 60),
            max_bytes: NonZeroU64::new(1024 * 1024 * 1024).unwrap(),
        }
    }
}

impl EventRetention {
    /// Read retention limits supplied by the launcher, if present.
    pub fn from_launch_env() -> io::Result<Option<Self>> {
        let age = env::var_os(MAX_AGE_ENV);
        let bytes = env::var_os(MAX_BYTES_ENV);
        if age.is_none() && bytes.is_none() {
            // Older launchers cannot publish a policy. The journal uses the
            // home's current limits, or the defaults for an unconfigured home.
            return Ok(None);
        }
        let mut retention = Self::default();
        if let Some(max_age) = age {
            let max_age = max_age
                .to_str()
                .ok_or_else(|| io::Error::other("invalid event retention age"))?;
            retention.max_age = Self::parse_age(max_age).map_err(io::Error::other)?;
        }
        if let Some(max_bytes) = bytes {
            retention.max_bytes = max_bytes
                .to_str()
                .and_then(|value| value.parse::<NonZeroU64>().ok())
                .filter(|value| value.get() >= MIN_EVENT_BUDGET_BYTES)
                .ok_or_else(|| io::Error::other("invalid event retention byte limit"))?;
        }
        Ok(Some(retention))
    }

    /// Parse an age such as `7d` or `12h`.
    pub fn parse_age(value: &str) -> Result<Duration, humantime::DurationError> {
        humantime::parse_duration(value)
    }

    /// Format an age for storage in config.json.
    pub fn format_age(age: Duration) -> String {
        humantime::format_duration(age).to_string()
    }
}
