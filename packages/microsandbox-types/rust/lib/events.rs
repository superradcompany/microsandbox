//! Shared settings for sandbox events.

use std::{num::NonZeroU64, time::Duration};

use serde::{Deserialize, Serialize};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Smallest configurable budget for a home, including space for event store metadata.
pub const MIN_EVENT_BUDGET_BYTES: u64 = 128 * 1024;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Retention limits for recorded events.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventRetention {
    /// Retain closed segments at most this long, unless space is needed sooner.
    pub max_age: Duration,
    /// Maximum accounted bytes per local home.
    pub max_bytes: NonZeroU64,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl EventRetention {
    /// Whether the limit can accommodate the event store's bookkeeping.
    pub const fn has_valid_budget(&self) -> bool {
        self.max_bytes.get() >= MIN_EVENT_BUDGET_BYTES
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

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Default for EventRetention {
    fn default() -> Self {
        Self {
            max_age: Duration::from_secs(7 * 24 * 60 * 60),
            max_bytes: NonZeroU64::new(1024 * 1024 * 1024).unwrap(),
        }
    }
}
