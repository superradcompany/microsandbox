//! Host event settings and sandbox recording defaults.

use std::{collections::BTreeSet, num::NonZeroU64, time::Duration};

use microsandbox_types::ConfigPatch;
use microsandbox_types::events::EventRetention;
use serde::{Deserialize, Serialize};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Host event retention and administrator label selection.
#[derive(Debug, Clone, Serialize, Deserialize, ConfigPatch)]
#[serde(default)]
#[config_patch(serde)]
pub struct HostEventsConfig {
    /// Maximum age of closed event log segments.
    #[serde(with = "retention_age")]
    pub max_age: Duration,

    /// Maximum accounted event store bytes per local home.
    #[serde(with = "retention_bytes")]
    pub max_bytes: NonZeroU64,

    /// Platform label keys to retain. Only managed configuration can set this policy.
    pub retain_platform_label_keys: BTreeSet<String>,

    /// Label prefixes to exclude. Only managed configuration can set this policy.
    /// An empty set explicitly excludes no prefixes.
    pub exclude_label_prefixes: Option<BTreeSet<String>>,
}

/// Host settings for the ordinary sandbox logs.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ConfigPatch)]
#[serde(default)]
#[config_patch(serde)]
pub struct HostLogsConfig {
    /// Write structured JSONL copies of ordinary sandbox logs.
    pub structured: bool,
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Default for HostEventsConfig {
    fn default() -> Self {
        let retention = EventRetention::default();
        Self {
            max_age: retention.max_age,
            max_bytes: retention.max_bytes,
            retain_platform_label_keys: BTreeSet::new(),
            exclude_label_prefixes: None,
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

mod retention_age {
    use super::*;

    pub(super) fn serialize<S: serde::Serializer>(
        age: &Duration,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&EventRetention::format_age(*age))
    }

    pub(super) fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Duration, D::Error> {
        let age = String::deserialize(deserializer)?;
        EventRetention::parse_age(&age)
            .map_err(|error| serde::de::Error::custom(format!("invalid events.max_age: {error}")))
    }
}

mod retention_bytes {
    use microsandbox_types::events::MIN_EVENT_BUDGET_BYTES;

    use super::*;

    pub(super) fn serialize<S: serde::Serializer>(
        bytes: &NonZeroU64,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        bytes.serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<NonZeroU64, D::Error> {
        let bytes = NonZeroU64::deserialize(deserializer)?;
        if bytes.get() < MIN_EVENT_BUDGET_BYTES {
            return Err(serde::de::Error::custom(format!(
                "events.max_bytes must be at least {MIN_EVENT_BUDGET_BYTES} bytes"
            )));
        }

        Ok(bytes)
    }
}
