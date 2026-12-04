//! Checked unary operations and prepared watch openings.

use microsandbox_protocol::{
    message::FLAG_TERMINAL,
    supervisor::{
        CompactSandboxIntent, CreateSandboxIntent, CreateSnapshotArchiveIntent,
        CreateSnapshotIntent, Empty, ForkSandboxIntent, GetRequest, InspectSandbox, ListSandboxes,
        ModifySandboxIntent, Mutation, MutationSubmission, OperationAccepted, OperationRecord,
        OperationSelector, ProvideOperationInputs, RequestDisposition, ResidentStateIntent,
        RestartSandboxIntent, RestoreSnapshotIntent, SandboxActionIntent, SandboxList,
        SandboxRecord, StartSandboxIntent, StopSupervisorIntent, StopSupervisorResult,
        SupervisorCapabilities, SupervisorError, SupervisorStatus, TouchSandboxIntent,
        WatchCatalog, WatchEnd, WatchOperationRequest,
    },
    wire,
};
use microsandbox_protocol_client::{EncodedMessage, Message, Request};
use serde::{Serialize, de::DeserializeOwned};

use crate::{SupervisorClientError, SupervisorClientResult, SupervisorProtocol};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Query supervisor health and catalog position.
#[derive(Debug, Clone, Copy, Default)]
pub struct GetSupervisorStatus;
/// Query generation-one supervisor facilities.
#[derive(Debug, Clone, Copy, Default)]
pub struct GetSupervisorCapabilities;
/// Request ordinary supervisor shutdown after zero-obligation admission.
#[derive(Debug, Clone, Copy)]
pub struct StopSupervisor(pub StopSupervisorIntent);
/// Look up a durable idempotent request.
#[derive(Debug, Clone, Copy)]
pub struct LookupRequest(pub GetRequest);
/// Inspect one sandbox.
#[derive(Debug, Clone)]
pub struct GetSandbox(pub InspectSandbox);
/// List a page of sandboxes.
#[derive(Debug, Clone)]
pub struct GetSandboxes(pub ListSandboxes);
/// Create durable sandbox state.
#[derive(Debug, Clone)]
pub struct CreateSandbox(pub MutationSubmission<CreateSandboxIntent>);
/// Start a sandbox runtime.
#[derive(Debug, Clone)]
pub struct StartSandbox(pub Mutation<StartSandboxIntent>);
/// Gracefully stop a sandbox runtime.
#[derive(Debug, Clone)]
pub struct StopSandbox(pub Mutation<SandboxActionIntent>);
/// Request a graceful guest-aware runtime drain.
#[derive(Debug, Clone)]
pub struct DrainSandbox(pub Mutation<SandboxActionIntent>);
/// Force-stop a sandbox runtime.
#[derive(Debug, Clone)]
pub struct KillSandbox(pub Mutation<SandboxActionIntent>);
/// Restart a sandbox runtime.
#[derive(Debug, Clone)]
pub struct RestartSandbox(pub Mutation<RestartSandboxIntent>);
/// Remove sandbox state.
#[derive(Debug, Clone)]
pub struct RemoveSandbox(pub Mutation<SandboxActionIntent>);
/// Apply a portable sandbox modification.
#[derive(Debug, Clone)]
pub struct ModifySandbox(pub MutationSubmission<ModifySandboxIntent>);
/// Pause a resident sandbox runtime.
#[derive(Debug, Clone)]
pub struct PauseSandbox(pub Mutation<ResidentStateIntent>);
/// Resume a resident sandbox runtime.
#[derive(Debug, Clone)]
pub struct ResumeSandbox(pub Mutation<ResidentStateIntent>);
/// Refresh durable sandbox activity.
#[derive(Debug, Clone)]
pub struct TouchSandbox(pub Mutation<TouchSandboxIntent>);
/// Fork one or many sandbox children.
#[derive(Debug, Clone)]
pub struct ForkSandbox(pub Mutation<ForkSandboxIntent>);
/// Plan or apply sandbox disk compaction.
#[derive(Debug, Clone)]
pub struct CompactSandbox(pub Mutation<CompactSandboxIntent>);
/// Capture a disk-only or full snapshot.
#[derive(Debug, Clone)]
pub struct CreateSnapshot(pub Mutation<CreateSnapshotIntent>);
/// Capture a direct archive from a supervised sandbox.
#[derive(Debug, Clone)]
pub struct CreateSnapshotArchive(pub Mutation<CreateSnapshotArchiveIntent>);
/// Restore a snapshot into a new supervised sandbox.
#[derive(Debug, Clone)]
pub struct RestoreSnapshot(pub MutationSubmission<RestoreSnapshotIntent>);
/// Look up one asynchronous operation.
#[derive(Debug, Clone, Copy)]
pub struct GetOperation(pub OperationSelector);
/// Request idempotent operation cancellation.
#[derive(Debug, Clone)]
pub struct CancelOperation(pub Mutation<OperationSelector>);
/// Request an idempotent retry of a failed operation.
#[derive(Debug, Clone)]
pub struct RetryOperation(pub Mutation<OperationSelector>);
/// Attach refreshed transient authority to a blocked operation.
#[derive(Debug, Clone)]
pub struct ProvideInputs(pub ProvideOperationInputs);
/// Prepare a catalog watch opening for [`microsandbox_protocol_client::Client::stream`].
#[derive(Debug, Clone)]
pub struct WatchSupervisor(pub WatchCatalog);
/// Prepare an operation watch opening.
#[derive(Debug, Clone, Copy)]
pub struct WatchOperation(pub WatchOperationRequest);

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl WatchSupervisor {
    /// Encode a stream-opening catalog request.
    pub fn message(&self) -> SupervisorClientResult<EncodedMessage> {
        prepared("supervisor.watch", &self.0)
    }
}

impl WatchOperation {
    /// Encode a stream-opening operation request.
    pub fn message(&self) -> SupervisorClientResult<EncodedMessage> {
        prepared("operation.watch", &self.0)
    }
}

/// Decode one nonterminal catalog event.
pub fn decode_catalog_event(
    response: Message,
) -> SupervisorClientResult<microsandbox_protocol::supervisor::CatalogEvent> {
    checked(response, false, "supervisor.event")
}

/// Decode one nonterminal operation event.
pub fn decode_operation_event(response: Message) -> SupervisorClientResult<OperationRecord> {
    checked(response, false, "operation.event")
}

/// Decode the terminal record for a supervisor catalog watch.
pub fn decode_catalog_watch_end(response: Message) -> SupervisorClientResult<WatchEnd> {
    checked(response, true, "supervisor.watch.end")
}

/// Decode the terminal record for an operation watch.
pub fn decode_operation_watch_end(response: Message) -> SupervisorClientResult<WatchEnd> {
    checked(response, true, "operation.watch.end")
}

/// Decode typed recovery details from a `revision_compacted` supervisor error.
pub fn decode_revision_compacted_details(
    error: &SupervisorError,
) -> SupervisorClientResult<microsandbox_protocol::supervisor::RevisionCompactedDetails> {
    if error.code != "revision_compacted" {
        return Err(SupervisorClientError::Client(
            microsandbox_protocol_client::ClientError::new(
                microsandbox_protocol_client::ErrorKind::InvalidData,
            ),
        ));
    }
    wire::decode_record(&error.details).map_err(Into::into)
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

macro_rules! unary_empty {
    ($request:ty, $response:ty, $request_name:literal, $response_name:literal) => {
        impl Request<SupervisorProtocol> for $request {
            type Response = $response;
            type Error = SupervisorClientError;

            fn message(&self) -> SupervisorClientResult<EncodedMessage> {
                prepared($request_name, &Empty {})
            }

            fn decode(&self, response: Message) -> SupervisorClientResult<Self::Response> {
                checked(response, true, $response_name)
            }
        }
    };
}

macro_rules! unary_tuple {
    ($request:ty, $response:ty, $request_name:literal, $response_name:literal) => {
        impl Request<SupervisorProtocol> for $request {
            type Response = $response;
            type Error = SupervisorClientError;

            fn message(&self) -> SupervisorClientResult<EncodedMessage> {
                prepared($request_name, &self.0)
            }

            fn decode(&self, response: Message) -> SupervisorClientResult<Self::Response> {
                checked(response, true, $response_name)
            }
        }
    };
}

macro_rules! unary_mutation {
    ($request:ty, $response:ty, $request_name:literal, $response_name:literal) => {
        impl Request<SupervisorProtocol> for $request {
            type Response = $response;
            type Error = SupervisorClientError;

            fn message(&self) -> SupervisorClientResult<EncodedMessage> {
                if !self.0.validate() {
                    return Err(microsandbox_protocol::wire::WireError::InvalidRecord.into());
                }
                prepared($request_name, &self.0)
            }

            fn decode(&self, response: Message) -> SupervisorClientResult<Self::Response> {
                checked(response, true, $response_name)
            }
        }
    };
}

macro_rules! unary_submission {
    ($request:ty, $response:ty, $request_name:literal, $limited_name:literal, $response_name:literal) => {
        impl Request<SupervisorProtocol> for $request {
            type Response = $response;
            type Error = SupervisorClientError;

            fn message(&self) -> SupervisorClientResult<EncodedMessage> {
                if !self.0.validate() {
                    return Err(microsandbox_protocol::wire::WireError::InvalidRecord.into());
                }
                let intent = &self.0.durable.mutation.intent;
                let name = if intent.create_options.jail_limits.is_empty() {
                    $request_name
                } else if intent.isolation_profile
                    == microsandbox_protocol::supervisor::HostIsolationProfile::LinuxJailV1.as_str()
                {
                    // Even a replay to an older supervisor must be an unknown operation, not a
                    // successful create that happened to skip unfamiliar fields.
                    $limited_name
                } else {
                    return Err(microsandbox_protocol::wire::WireError::InvalidRecord.into());
                };
                prepared(name, &self.0)
            }

            fn decode(&self, response: Message) -> SupervisorClientResult<Self::Response> {
                checked(response, true, $response_name)
            }
        }
    };
}

unary_empty!(
    GetSupervisorStatus,
    SupervisorStatus,
    "supervisor.status",
    "supervisor.status.result"
);
unary_empty!(
    GetSupervisorCapabilities,
    SupervisorCapabilities,
    "supervisor.capabilities",
    "supervisor.capabilities.result"
);
unary_tuple!(
    StopSupervisor,
    StopSupervisorResult,
    "supervisor.stop",
    "supervisor.stop.result"
);
unary_tuple!(
    LookupRequest,
    RequestDisposition,
    "request.get",
    "request.get.result"
);
unary_tuple!(
    GetSandbox,
    SandboxRecord,
    "sandbox.inspect",
    "sandbox.inspect.result"
);
unary_tuple!(
    GetSandboxes,
    SandboxList,
    "sandbox.list",
    "sandbox.list.result"
);
unary_submission!(
    CreateSandbox,
    OperationAccepted,
    "sandbox.create",
    "sandbox.create.limited",
    "operation.accepted"
);
unary_mutation!(
    StartSandbox,
    OperationAccepted,
    "sandbox.start",
    "operation.accepted"
);
unary_mutation!(
    StopSandbox,
    OperationAccepted,
    "sandbox.stop",
    "operation.accepted"
);
unary_mutation!(
    DrainSandbox,
    OperationAccepted,
    "sandbox.drain",
    "operation.accepted"
);
unary_mutation!(
    KillSandbox,
    OperationAccepted,
    "sandbox.kill",
    "operation.accepted"
);
unary_mutation!(
    RestartSandbox,
    OperationAccepted,
    "sandbox.restart",
    "operation.accepted"
);
unary_mutation!(
    RemoveSandbox,
    OperationAccepted,
    "sandbox.remove",
    "operation.accepted"
);
unary_mutation!(
    ModifySandbox,
    OperationAccepted,
    "sandbox.modify",
    "operation.accepted"
);
unary_mutation!(
    PauseSandbox,
    OperationAccepted,
    "sandbox.pause",
    "operation.accepted"
);
unary_mutation!(
    ResumeSandbox,
    OperationAccepted,
    "sandbox.resume",
    "operation.accepted"
);
unary_mutation!(
    TouchSandbox,
    OperationAccepted,
    "sandbox.touch",
    "operation.accepted"
);
unary_mutation!(
    ForkSandbox,
    OperationAccepted,
    "sandbox.fork",
    "operation.accepted"
);
unary_mutation!(
    CompactSandbox,
    OperationAccepted,
    "sandbox.compact",
    "operation.accepted"
);
unary_mutation!(
    CreateSnapshot,
    OperationAccepted,
    "snapshot.create",
    "operation.accepted"
);
unary_mutation!(
    CreateSnapshotArchive,
    OperationAccepted,
    "snapshot.create_archive",
    "operation.accepted"
);
unary_submission!(
    RestoreSnapshot,
    OperationAccepted,
    "snapshot.restore",
    "snapshot.restore.limited",
    "operation.accepted"
);
unary_tuple!(
    GetOperation,
    OperationRecord,
    "operation.get",
    "operation.get.result"
);
unary_mutation!(
    CancelOperation,
    OperationRecord,
    "operation.cancel",
    "operation.action.result"
);
unary_mutation!(
    RetryOperation,
    OperationRecord,
    "operation.retry",
    "operation.action.result"
);
unary_tuple!(
    ProvideInputs,
    OperationRecord,
    "operation.provide_inputs",
    "operation.action.result"
);

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn prepared(name: &str, payload: &impl Serialize) -> SupervisorClientResult<EncodedMessage> {
    Ok(EncodedMessage::new(name, wire::encode(payload)?))
}

fn checked<T: DeserializeOwned>(
    response: Message,
    terminal: bool,
    name: &str,
) -> SupervisorClientResult<T> {
    let expected_terminal = if terminal { FLAG_TERMINAL } else { 0 };
    if response.v != 1 || response.id == 0 {
        return Err(SupervisorClientError::InvalidResponse {
            response: Box::new(response),
        });
    }
    if response.t == "supervisor.error" {
        if response.flags != FLAG_TERMINAL {
            return Err(SupervisorClientError::InvalidResponse {
                response: Box::new(response),
            });
        }
        let error: SupervisorError = match response.payload() {
            Ok(error) => error,
            Err(_) => {
                return Err(SupervisorClientError::InvalidResponse {
                    response: Box::new(response),
                });
            }
        };
        return Err(SupervisorClientError::Peer {
            error,
            response: Box::new(response),
        });
    }
    if response.flags != expected_terminal || response.t != name {
        return Err(SupervisorClientError::InvalidResponse {
            response: Box::new(response),
        });
    }
    response
        .payload()
        .map_err(|_| SupervisorClientError::InvalidResponse {
            response: Box::new(response),
        })
}
