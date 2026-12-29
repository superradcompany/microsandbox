//! Structured host-side network policy records carried by the sandbox log stream.

use std::net::SocketAddr;

use microsandbox_types_macros::ConfigPatch;
use serde::{Deserialize, Serialize};

use crate::Direction;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Current structured record version.
pub const VERSION: u8 = 1;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Category of sandbox events to record or read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum EventCategory {
    /// Network policy decisions, including DNS, connections, and secrets.
    Network,
}

/// One entry in the `events.record` list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(untagged)]
pub enum EventRecordingSelector {
    /// Record the category's default events.
    Category(EventCategory),
    /// Record events matching the explicit filter.
    Filter(EventRecordingFilter),
}

/// Recording filter with fields specific to an event category.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(tag = "category", rename_all = "snake_case")]
#[non_exhaustive]
pub enum EventRecordingFilter {
    /// Match network policy events.
    Network(NetworkEventFilter),
}

/// Sandbox event recording options.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ConfigPatch)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(default)]
#[config_patch(serde_lossless)]
pub struct SandboxEvents {
    /// Select decisions to record. An empty list disables recording.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record: Option<Vec<EventRecordingSelector>>,
}

/// A policy decision logged by the sandbox runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct NetworkEventRecord {
    /// Log record schema version.
    pub version: u8,
    /// Runtime run that made the decision, when recorded by the producer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<i32>,
    /// Decision category.
    pub kind: NetworkEventKind,
    /// Policy outcome.
    pub outcome: NetworkEventOutcome,
    /// DNS name, guest-visible destination, or ingress listener address.
    pub destination: String,
    /// Direction relative to the sandbox.
    pub direction: Direction,
    /// Protocol at the decision point.
    pub protocol: String,
    /// Machine-readable reason for denials, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Peer address for a published-port ingress decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<SocketAddr>,
    /// Guest-visible address for a hostname-attributed event when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_dst: Option<SocketAddr>,
    /// Secret attribution. Contains no request values.
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub secret: Option<NetworkEventSecret>,
}

/// Policy decision category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum NetworkEventKind {
    /// DNS query or response.
    Dns,
    /// TCP, UDP, or ICMP admission.
    Connection,
    /// Secret substitution or violation.
    Secret,
}

/// Result of a policy decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum NetworkEventOutcome {
    /// Policy admitted the operation.
    Allowed,
    /// Policy denied the operation.
    Denied,
    /// The secret handler accepted rewritten bytes for forwarding.
    Substituted,
    /// A secret placeholder was blocked without a diagnostic log.
    Blocked,
    /// A secret placeholder was blocked and a violation was logged.
    BlockedAndLogged,
    /// A secret placeholder was blocked and sandbox termination was requested.
    BlockedAndTerminated,
    /// An observed secret placeholder was accepted for forwarding unchanged.
    Passthrough,
}

/// Fields to match before publishing a network event.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct NetworkEventFilter {
    /// Match this kind. Omission includes every kind.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<NetworkEventKind>,
    /// Match any of these outcomes. Omission or `Denied` selects DNS and
    /// connection denials and logged or terminating secret violations.
    /// The silent `Blocked` outcome must be explicitly selected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcomes: Option<Vec<NetworkEventOutcome>>,
    /// Match any of these directions. Omission includes both directions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub directions: Option<Vec<Direction>>,
}

/// Metadata for a secret policy event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct NetworkEventSecret {
    /// Environment variable exposed to the sandbox for this credential.
    pub secret_env_var: String,
    /// Request location, such as a header, query, or body.
    pub location: String,
    /// Injection field name when attributable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// Method from the original request, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Original request path with the query string removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// HTTP/2 stream carrying the request, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http2_stream_id: Option<u32>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SandboxEvents {
    /// Whether recording was omitted from the configuration.
    pub fn is_unset(&self) -> bool {
        self.record.is_none()
    }

    /// Whether any decisions are selected.
    pub fn is_enabled(&self) -> bool {
        self.record
            .as_ref()
            .is_some_and(|selectors| !selectors.is_empty())
    }
}

impl EventCategory {
    /// Stable configuration and output spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Network => "network",
        }
    }
}

impl EventRecordingSelector {
    /// Resolve the network filter selected by this entry.
    pub fn network_filter(&self) -> NetworkEventFilter {
        match self {
            Self::Category(EventCategory::Network) => NetworkEventFilter::default(),
            Self::Filter(EventRecordingFilter::Network(filter)) => filter.clone(),
        }
    }
}

impl std::str::FromStr for EventCategory {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "network" => Ok(Self::Network),
            _ => Err(format!(
                "unknown event category {value:?}; expected network"
            )),
        }
    }
}

impl From<EventCategory> for EventRecordingSelector {
    fn from(category: EventCategory) -> Self {
        Self::Category(category)
    }
}

impl From<EventRecordingFilter> for EventRecordingSelector {
    fn from(filter: EventRecordingFilter) -> Self {
        Self::Filter(filter)
    }
}

impl NetworkEventRecord {
    /// Construct a record with its common attribution fields.
    pub fn new(
        kind: NetworkEventKind,
        outcome: NetworkEventOutcome,
        destination: String,
        direction: Direction,
        protocol: impl Into<String>,
    ) -> Self {
        Self {
            version: VERSION,
            run_id: None,
            kind,
            outcome,
            destination,
            direction,
            protocol: protocol.into(),
            reason: None,
            peer: None,
            guest_dst: None,
            secret: None,
        }
    }
    /// Direction spelling used in the event schema.
    pub const fn direction_name(&self) -> &'static str {
        self.direction.as_str()
    }
}

impl NetworkEventFilter {
    /// Record denials by default, with no restriction on kind or direction.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether the record satisfies every field of this filter.
    pub fn matches(&self, record: &NetworkEventRecord) -> bool {
        self.matches_decision(record.kind, record.outcome, record.direction)
    }

    /// Whether this filter selects a decision before its details are built.
    pub fn matches_decision(
        &self,
        kind: NetworkEventKind,
        outcome: NetworkEventOutcome,
        direction: Direction,
    ) -> bool {
        let denial = matches!(
            outcome,
            NetworkEventOutcome::Denied
                | NetworkEventOutcome::BlockedAndLogged
                | NetworkEventOutcome::BlockedAndTerminated
        );

        self.kind.is_none_or(|selected| selected == kind)
            && self.outcomes.as_ref().map_or(denial, |outcomes| {
                outcomes.contains(&outcome)
                    || (denial && outcomes.contains(&NetworkEventOutcome::Denied))
            })
            && self.directions.as_ref().is_none_or(|directions| {
                directions.contains(&direction) || directions.contains(&Direction::Any)
            })
    }
}

impl NetworkEventSecret {
    /// Construct secret attribution from its identity and request location.
    pub fn new(secret_env_var: String, location: String) -> Self {
        Self {
            secret_env_var,
            location,
            field: None,
            method: None,
            path: None,
            http2_stream_id: None,
        }
    }
}

impl NetworkEventKind {
    /// Stable SDK and log spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::Connection => "connection",
            Self::Secret => "secret",
        }
    }
}

impl NetworkEventOutcome {
    /// Stable SDK and log spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Denied => "denied",
            Self::Substituted => "substituted",
            Self::Blocked => "blocked",
            Self::BlockedAndLogged => "blocked_and_logged",
            Self::BlockedAndTerminated => "blocked_and_terminated",
            Self::Passthrough => "passthrough",
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    #[test]
    fn only_explicit_filters_select_silent_blocks_or_passthrough() {
        use NetworkEventKind::{Dns, Secret};
        use NetworkEventOutcome::{
            Blocked, BlockedAndLogged, BlockedAndTerminated, Denied, Passthrough,
        };

        let default = NetworkEventFilter::default();
        assert!(default.matches_decision(Dns, Denied, Direction::Egress));
        assert!(default.matches_decision(Secret, BlockedAndLogged, Direction::Egress));
        assert!(default.matches_decision(Secret, BlockedAndTerminated, Direction::Egress));
        assert!(!default.matches_decision(Secret, Blocked, Direction::Egress));
        assert!(!default.matches_decision(Secret, Passthrough, Direction::Egress));

        let selected: NetworkEventFilter = serde_json::from_str(
            r#"{"kind":"secret","outcomes":["blocked","passthrough"],"directions":["egress"]}"#,
        )
        .unwrap();
        assert!(selected.matches_decision(Secret, Blocked, Direction::Egress));
        assert!(selected.matches_decision(Secret, Passthrough, Direction::Egress));
        assert!(!selected.matches_decision(Secret, BlockedAndLogged, Direction::Egress));
        assert!(!selected.matches_decision(Secret, Passthrough, Direction::Ingress));
        assert!(!selected.matches_decision(Dns, Denied, Direction::Egress));
    }

    #[test]
    fn stored_records_preserve_the_shared_event_contract() {
        let fixtures: Vec<Value> =
            serde_json::from_str(include_str!("fixtures/sandbox-events-v1.json")).unwrap();

        for fixture in fixtures {
            let stored = &fixture["stored"];
            let record: NetworkEventRecord = serde_json::from_value(stored.clone()).unwrap();
            assert_eq!(serde_json::to_value(record).unwrap(), *stored);
        }
    }
}
