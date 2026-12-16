//! Public selectors and saved settings for sandbox event recording.

use microsandbox_types::network_event::{NetworkEventFilter, NetworkEventOutcome};
use serde::{Deserialize, Deserializer, Serialize};

use super::EventCategory;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// One entry in the `events.record` list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum EventRecordingSelector {
    /// Record the category's default events.
    Category(EventCategory),
    /// Record events matching the explicit filter.
    Filter(EventRecordingFilter),
}

/// An explicit recording filter with fields specific to its event category.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "category", rename_all = "snake_case")]
#[non_exhaustive]
pub enum EventRecordingFilter {
    /// Match network policy events.
    Network(NetworkEventFilter),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub(crate) struct NetworkEventRecording(Vec<NetworkEventFilter>);

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl NetworkEventRecording {
    pub(crate) fn from_selectors(
        selectors: impl IntoIterator<Item = EventRecordingSelector>,
    ) -> Self {
        Self(
            selectors
                .into_iter()
                .map(|selector| match selector {
                    EventRecordingSelector::Category(EventCategory::Network) => {
                        NetworkEventFilter::default()
                    }
                    EventRecordingSelector::Filter(EventRecordingFilter::Network(filter)) => filter,
                })
                .collect(),
        )
    }

    pub(crate) fn is_disabled(&self) -> bool {
        self.0.is_empty()
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl<'de> Deserialize<'de> for NetworkEventRecording {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum SavedRecording {
            Filters(Vec<NetworkEventFilter>),
            Enabled(bool),
        }

        Ok(match SavedRecording::deserialize(deserializer)? {
            SavedRecording::Filters(filters) => Self(filters),
            SavedRecording::Enabled(false) => Self::default(),
            // Earlier PR builds saved a boolean and recorded all outcomes.
            SavedRecording::Enabled(true) => {
                let mut filter = NetworkEventFilter::default();
                filter.outcomes = Some(vec![
                    NetworkEventOutcome::Allowed,
                    NetworkEventOutcome::Denied,
                    NetworkEventOutcome::Substituted,
                ]);
                Self(vec![filter])
            }
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::SandboxConfig;

    #[test]
    fn saved_recording_from_earlier_pr_builds_preserves_outcomes() {
        let mut saved = serde_json::to_value(SandboxConfig::default()).unwrap();
        saved["network_policy_events"] = json!(true);

        let config: SandboxConfig = serde_json::from_value(saved).unwrap();
        assert!(config.records_network_policy_events());
        let saved = serde_json::to_value(config).unwrap();
        assert_eq!(
            saved["network_event_recording"],
            json!([{"outcomes": ["allowed", "denied", "substituted"]}])
        );
        assert!(saved.get("network_policy_events").is_none());
    }
}
