//! Structured host-side network policy records carried by the sandbox log stream.

use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

use crate::Direction;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Dedicated tracing target for policy events.
pub const TARGET: &str = "microsandbox_network::policy_event";

/// Prefix followed by a single JSON record in the runtime log.
pub const RECORD_PREFIX: &str = "DEBUG microsandbox_network::policy_event: ";

/// Current structured record version.
pub const VERSION: u8 = 1;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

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
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum NetworkEventOutcome {
    /// Policy admitted the operation.
    Allowed,
    /// Policy denied the operation.
    Denied,
    /// The secret handler accepted rewritten bytes for forwarding.
    Substituted,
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
        match self.direction {
            Direction::Ingress => "ingress",
            Direction::Egress => "egress",
            Direction::Any => "any",
        }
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
