//! Stable supervisor identifiers, requests, projections, and stream records.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::SnapshotCaptureOptions;

//--------------------------------------------------------------------------------------------------
// Types: Identities
//--------------------------------------------------------------------------------------------------

fixed_bytes!(
    /// One SDK or CLI process participating in setup diagnostics.
    ClientInstanceId,
    16
);
fixed_bytes!(
    /// One running supervisor process, replaced on every restart.
    SupervisorInstanceId,
    16
);
fixed_bytes!(
    /// Stable lineage identity retained across runtime restarts.
    SandboxLineageId,
    16
);
fixed_bytes!(
    /// Identity of one concrete runtime boot.
    RuntimeBootId,
    16
);
fixed_bytes!(
    /// Idempotency identity of one mutating supervisor request.
    SupervisorRequestId,
    16
);
fixed_bytes!(
    /// Durable asynchronous supervisor operation identity.
    OperationId,
    16
);
fixed_bytes!(
    /// Process-local identity of one transient input delivery attempt.
    InputDeliveryId,
    16
);
fixed_bytes!(
    /// Digest of one canonical microsandbox home path.
    HomeDigest,
    32
);
fixed_bytes!(
    /// Fingerprint of a non-secret host policy setting. Never an authorization token.
    PolicyDigest,
    32
);

/// Named fingerprints let a context reject the wrong host configuration without exposing values.
pub type SupervisorHostPolicy = std::collections::BTreeMap<String, PolicyDigest>;

/// Operation-scoped identity of one declared transient input requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct InputSlotId(pub u32);

//--------------------------------------------------------------------------------------------------
// Types: Common Records
//--------------------------------------------------------------------------------------------------

/// Empty map payload used by parameterless requests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Empty {}

/// Versioned canonical CBOR document owned by a higher-level domain schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionedDocument {
    /// Schema generation understood by the producer.
    pub schema_generation: u32,
    /// Canonical CBOR bytes; the supervisor stores and hashes these bytes exactly.
    #[serde(with = "serde_bytes")]
    pub cbor: Vec<u8>,
}

/// Stable sandbox selector with an explicit, extensible discriminator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SandboxLocator {
    /// Select by preferred immutable lineage identity.
    Lineage {
        /// Stable lineage identity.
        lineage_id: SandboxLineageId,
    },
    /// Select by a human-readable name within the canonical home.
    Name {
        /// Cataloged sandbox name.
        name: String,
    },
}

/// Idempotent mutation wrapper shared by every semantic write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mutation<T> {
    /// UUIDv7 request identity retained for request lookup and replay detection.
    pub supervisor_request_id: SupervisorRequestId,
    /// Optional optimistic-concurrency guard over the durable catalog.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_catalog_revision: Option<u64>,
    /// Canonical intent whose fingerprint must remain stable for this request ID.
    pub intent: T,
}

/// Durable, non-secret input requirement admitted with a semantic mutation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InputRequirement {
    /// Replace the inline value of the one-based secret patch entry at this slot.
    InlineSecret {
        /// One-based index into the durable secret patch.
        slot_id: InputSlotId,
    },
    /// One-shot basic authentication used only while preparing an OCI image.
    RegistryAuth {
        /// Operation-scoped slot identity.
        slot_id: InputSlotId,
        /// Exact OCI reference whose registry may receive the credential.
        registry_reference: String,
    },
}

/// Sensitive basic registry authentication carried only in transient memory.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensitiveRegistryAuth {
    /// Registry username.
    pub username: Zeroizing<String>,
    /// Registry password or bearer token.
    pub password: Zeroizing<String>,
}

/// One typed transient input value matched to a durable requirement.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TransientInput {
    /// Value retained only until the corresponding supervisor effect consumes the lease.
    InlineSecret {
        /// One-based index into the durable secret patch.
        slot_id: InputSlotId,
        /// Cleared when this delivery or its lease is dropped.
        value: Zeroizing<String>,
    },
    /// One-shot OCI registry authentication.
    RegistryAuth {
        /// Requirement slot receiving this value.
        slot_id: InputSlotId,
        /// Sensitive credential value.
        auth: SensitiveRegistryAuth,
    },
}

/// One bounded process-local delivery of transient operation authority.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransientInputDelivery {
    /// Process-local deduplication identity.
    pub input_delivery_id: InputDeliveryId,
    /// Typed values attached atomically after complete validation.
    pub inputs: Vec<TransientInput>,
}

/// Canonical durable portion of a mutation that may require transient authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableMutation<T> {
    /// Ordinary semantic mutation and idempotency identity.
    pub mutation: Mutation<T>,
    /// Canonically ordered, non-secret requirements included in its fingerprint.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub input_requirements: Vec<InputRequirement>,
}

/// One-call submission combining durable intent with optional transient authority.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutationSubmission<T> {
    /// Durable portion that may be replayed across supervisor restarts.
    pub durable: DurableMutation<T>,
    /// Optional process-local values, excluded from request fingerprinting and persistence.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transient_inputs: Option<TransientInputDelivery>,
}

/// Attach refreshed transient authority to an existing blocked operation.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvideOperationInputs {
    /// Existing durable operation receiving the values.
    pub operation_id: OperationId,
    /// Persisted originating request identity used to prevent cross-operation attachment.
    pub origin_supervisor_request_id: SupervisorRequestId,
    /// Process-local delivery to validate and attach.
    pub delivery: TransientInputDelivery,
}

/// Durable owner of a local sandbox and its active runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalControlMode {
    /// The invoking SDK or CLI owns the runtime directly.
    Direct,
    /// The home supervisor owns lifecycle convergence.
    Supervised,
}

/// Requested durable sandbox lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesiredSandboxState {
    /// The sandbox should not have a running runtime.
    Stopped,
    /// The sandbox should have a running runtime.
    Running,
    /// The sandbox and all of its owned state should be absent.
    Absent,
}

/// Last supervisor observation of a sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservedSandboxState {
    /// No durable or runtime state exists.
    Absent,
    /// Durable sandbox creation is underway.
    Creating,
    /// Runtime launch is underway.
    Starting,
    /// A runtime is alive and controllable.
    Running,
    /// The resident runtime is user-paused.
    Paused,
    /// Graceful shutdown is underway.
    Stopping,
    /// Durable state exists without a running runtime.
    Stopped,
    /// Reconciliation is retrying or recovering ambiguous work.
    Recovering,
    /// Reconciliation stopped after a durable failure.
    Failed,
    /// Ownership or external-effect outcome is not yet provable.
    Uncertain,
    /// Durable removal is underway.
    Removing,
}

/// Durable asynchronous operation lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationLifecycle {
    /// Accepted but not yet executing.
    Pending,
    /// Execution or reconciliation is underway.
    Running,
    /// Progress requires a named prerequisite or operator-visible condition.
    Blocked,
    /// The supervisor is resolving an ambiguous or retryable effect.
    Recovering,
    /// The requested durable outcome was reached.
    Succeeded,
    /// Execution ended with a durable failure record.
    Failed,
    /// Cancellation reached a safe operation-specific boundary.
    Canceled,
    /// A newer intent replaced this operation before it committed an external effect.
    Superseded,
}

/// Retry classification attached to structured supervisor failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetryClass {
    /// Repeating the request cannot fix the condition.
    Never,
    /// Inspect current state before choosing a new request.
    AfterInspect,
    /// Replaying the same semantic request is safe.
    SameRequest,
    /// Retry only after observing a newer catalog revision.
    AfterRevision,
    /// Operator action is required before another attempt.
    AfterOperatorAction,
}

/// Safe next action included with a public supervisor failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafeAction {
    /// No automatic or caller action is safe.
    None,
    /// Inspect the sandbox or operation before deciding.
    Inspect,
    /// Replay the exact same semantic request identity and body.
    RetrySameRequest,
    /// Wait for a newer catalog revision before retrying.
    WaitForRevision,
    /// An operator must resolve the condition.
    OperatorAction,
    /// Supply a fresh typed transient input delivery for the same operation.
    ResubmitInputs,
}

/// Structured supervisor failure returned during setup or an operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupervisorError {
    /// Stable machine-readable code.
    pub code: String,
    /// Whether and how another attempt may proceed.
    pub retry_class: RetryClass,
    /// Safe caller action for this failure.
    pub safe_action: SafeAction,
    /// Sanitized, bounded human-readable diagnostic.
    pub message: String,
    /// Optional canonical CBOR details for code-specific diagnostics.
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "serde_bytes")]
    pub details: Vec<u8>,
}

//--------------------------------------------------------------------------------------------------
// Types: Supervisor Projections
//--------------------------------------------------------------------------------------------------

/// Work that prevents an ordinary supervisor shutdown.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupervisorObligations {
    /// Active or starting supervised runtimes.
    pub active_runtimes: u64,
    /// Accepted operations without terminal records.
    pub non_terminal_operations: u64,
    /// Pending restart-policy work.
    pub restart_obligations: u64,
    /// Resource leases that still require renewal or release.
    pub leases: u64,
    /// Cleanup records not yet observed terminal.
    pub cleanup_obligations: u64,
    /// Ownership or effect outcomes still being recovered.
    pub authority_recovery: u64,
}

/// Supervisor health, capacity, and durable catalog position.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupervisorStatus {
    /// Identity of this running process.
    pub supervisor_instance_id: SupervisorInstanceId,
    /// Immutable lifetime profile selected at process start.
    pub launch_profile: super::LaunchProfile,
    /// Current committed catalog revision.
    pub catalog_revision: u64,
    /// Oldest event revision retained for watch resumption.
    pub oldest_catalog_revision: u64,
    /// Number of cataloged sandboxes.
    pub sandbox_count: u64,
    /// Number of runtime processes currently observed alive.
    pub running_count: u64,
    /// Work that prevents an ordinary shutdown.
    pub obligations: SupervisorObligations,
    /// Whether startup reconciliation has completed.
    pub reconciled: bool,
    /// Whether this instance is rejecting new mutations while draining.
    pub draining: bool,
    /// Whether an ordinary stop may exit immediately.
    pub shutdown_eligible: bool,
}

/// Facilities implemented by the connected supervisor generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupervisorCapabilities {
    /// Complete request-kind registry accepted by this process.
    pub request_kinds: Vec<String>,
    /// Named isolation profiles available on this host.
    pub isolation_profiles: Vec<String>,
    /// Sanitized host feature identifiers relevant to supervised launch.
    pub host_features: Vec<String>,
    /// Highest portable sandbox configuration generation accepted.
    pub sandbox_spec_generation: u32,
    /// Highest operation-result document generation emitted.
    pub operation_result_generation: u32,
}

/// Request an ordinary supervisor shutdown without force semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StopSupervisorIntent {
    /// UUIDv7 identity used to deduplicate the administrative request.
    pub supervisor_request_id: SupervisorRequestId,
}

/// Result returned when an ordinary supervisor shutdown is admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StopSupervisorResult {
    /// Whether the instance entered draining state.
    pub accepted: bool,
    /// Zero-obligation snapshot that authorized exit.
    pub obligations: SupervisorObligations,
}

/// Direct SDK endpoint discovery for one active supervised runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeEndpoints {
    /// Opaque local endpoint used for guest agent traffic.
    pub agent: String,
    /// Opaque local endpoint or handle used for metrics reads.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metrics: Option<String>,
    /// Opaque local endpoint or handle used for log reads.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logs: Option<String>,
}

/// One sandbox projection returned by inspect, list, and events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxRecord {
    /// Stable lineage identity.
    pub lineage_id: SandboxLineageId,
    /// Name within the canonical home.
    pub name: String,
    /// Durable control owner.
    pub control_mode: LocalControlMode,
    /// Requested durable lifecycle.
    pub desired_state: DesiredSandboxState,
    /// Last observed lifecycle.
    pub observed_state: ObservedSandboxState,
    /// Monotonic desired-intent revision for this lineage.
    pub intent_revision: u64,
    /// Current desired portable configuration generation.
    pub desired_config_generation: u64,
    /// Current runtime boot, when one is alive or still being reconciled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime_boot_id: Option<RuntimeBootId>,
    /// Direct data-plane endpoints for the exact active runtime.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoints: Option<RuntimeEndpoints>,
    /// Selected local isolation profile.
    pub isolation_profile: String,
    /// Explicit choices retained for this lineage, distinct from boot evidence.
    #[serde(default, skip_serializing_if = "super::JailLimitRequest::is_empty")]
    pub jail_limits_requested: super::JailLimitRequest,
    /// Verified effective settings of the indicated boot. No receipt means unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jail_limits_applied: Option<super::JailLimitRequest>,
    /// Operation currently converging this lineage, when any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_operation_id: Option<OperationId>,
    /// Public recovery failure, when convergence is blocked or uncertain.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_error: Option<SupervisorError>,
    /// Catalog revision that last changed this projection.
    pub catalog_revision: u64,
}

/// Action that may be applied to an existing operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationAction {
    /// Request cancellation at the next safe boundary.
    Cancel,
    /// Append another eligible recovery attempt.
    Retry,
    /// Inspect the affected sandbox before taking further action.
    Inspect,
    /// Resolve the named condition outside the protocol.
    OperatorAction,
    /// Supply fresh transient operation authority.
    ResubmitInputs,
}

/// One asynchronous operation projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationRecord {
    /// Stable operation identity.
    pub operation_id: OperationId,
    /// Idempotency identity of the originating resource mutation.
    pub origin_supervisor_request_id: SupervisorRequestId,
    /// Stable dotted operation kind.
    pub kind: String,
    /// Target sandbox, when the operation is sandbox-scoped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sandbox_lineage_id: Option<SandboxLineageId>,
    /// Lineage intent revision admitted with this operation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub intent_revision: Option<u64>,
    /// Current durable lifecycle.
    pub lifecycle: OperationLifecycle,
    /// Stable operation-specific phase.
    pub current_phase: String,
    /// Monotonic operation progress revision.
    pub progress_revision: u64,
    /// Bounded typed progress document.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub progress: Option<VersionedDocument>,
    /// Current public blocker or terminal error.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<SupervisorError>,
    /// Terminal typed result, when any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<VersionedDocument>,
    /// Actions that are currently safe for callers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub safe_actions: Vec<OperationAction>,
    /// Catalog revision containing this projection.
    pub catalog_revision: u64,
}

/// Durable disposition of a previously used semantic request identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestDispositionKind {
    /// The semantic request was durably admitted.
    Accepted,
    /// The semantic request was durably rejected before effects.
    Rejected,
}

/// Safe request-recovery projection; it never exposes request fingerprints or bodies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestDisposition {
    /// Queried semantic request identity.
    pub supervisor_request_id: SupervisorRequestId,
    /// Original dotted request kind.
    pub request_kind: String,
    /// Durable admission result.
    pub disposition: RequestDispositionKind,
    /// Operation created by the request, when any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<OperationId>,
    /// Revision that recorded the disposition.
    pub recorded_catalog_revision: u64,
    /// Current catalog revision at lookup time.
    pub current_catalog_revision: u64,
    /// Bounded public result for accepted non-operation actions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response: Option<VersionedDocument>,
    /// Stable public rejection returned for a durably rejected request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<SupervisorError>,
    /// Unix timestamp after which lookup retention is not guaranteed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retained_until_unix_ms: Option<u64>,
}

/// Acceptance response returned before asynchronous convergence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationAccepted {
    /// Existing or newly created durable operation identity.
    pub operation_id: OperationId,
    /// Request identity used for idempotent lookup.
    pub supervisor_request_id: SupervisorRequestId,
    /// Target lineage allocated or selected by the request.
    pub sandbox_lineage_id: SandboxLineageId,
    /// Lineage intent revision admitted by this request.
    pub intent_revision: u64,
    /// Catalog revision that committed acceptance.
    pub catalog_revision: u64,
    /// Current lifecycle, including an immediately terminal success.
    pub lifecycle: OperationLifecycle,
    /// Current operation-specific phase.
    pub current_phase: String,
    /// Whether the operation was already terminal when this response was produced.
    pub already_terminal: bool,
}

//--------------------------------------------------------------------------------------------------
// Types: Requests
//--------------------------------------------------------------------------------------------------

/// Durable host-side options needed to reproduce direct local creation semantics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxCreateOptions {
    /// Required per-run limits. Never send nonempty limits to a profile-only endpoint.
    #[serde(default, skip_serializing_if = "super::JailLimitRequest::is_empty")]
    pub jail_limits: super::JailLimitRequest,
    /// Explicitly avoid ambient registry credentials for this operation.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub registry_anonymous: bool,
    /// Access the selected OCI registry over plain HTTP.
    #[serde(default)]
    pub registry_insecure: bool,
    /// Additional PEM-encoded registry trust roots resolved by the submitting SDK.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub registry_ca_certs: Vec<serde_bytes::ByteBuf>,
    /// Replace a sandbox that already owns the requested name.
    #[serde(default)]
    pub replace_existing: bool,
    /// Graceful stop budget used while replacing an active sandbox.
    #[serde(default)]
    pub replace_timeout_ms: u64,
}

/// Sandbox creation intent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateSandboxIntent {
    /// Stable lineage identity generated by the client for lost-response recovery.
    pub sandbox_lineage_id: SandboxLineageId,
    /// Name to reserve within the canonical home.
    pub name: String,
    /// Portable SDK-owned sandbox specification.
    pub spec: VersionedDocument,
    /// Non-secret host-side behavior omitted from the persisted sandbox specification.
    pub create_options: SandboxCreateOptions,
    /// Exact launch isolation profile, such as `none` or `linux-jail-v1`.
    pub isolation_profile: String,
}

/// Sandbox target shared by lifecycle mutations without extra options.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxActionIntent {
    /// Target sandbox.
    pub sandbox: SandboxLocator,
}

/// Sandbox restart intent preserving the existing SDK convergence policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestartSandboxIntent {
    /// Target sandbox.
    pub sandbox: SandboxLocator,
    /// Force termination instead of requesting graceful shutdown.
    pub force: bool,
    /// Graceful-shutdown completion budget in milliseconds.
    pub timeout_ms: u64,
    /// Whether the replacement runtime should be detached from the caller.
    pub detached: bool,
}

/// Sandbox start intent with legal stopped-state ownership overrides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartSandboxIntent {
    /// Target sandbox.
    pub sandbox: SandboxLocator,
    /// Explicit owner transition applied only while terminal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub control_mode: Option<LocalControlMode>,
    /// Explicit isolation transition applied only while terminal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub isolation_profile: Option<String>,
}

/// Sandbox modification intent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModifySandboxIntent {
    /// Return exact runtime resize operation identities when requested by a binding.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub track_resize: bool,
    /// Target sandbox.
    pub sandbox: SandboxLocator,
    /// Portable SDK-owned modification patch.
    pub patch: VersionedDocument,
    /// Explicit modification policy; unknown policies fail decoding before admission.
    pub apply_policy: microsandbox_types::ModificationPolicy,
}

/// Resident pause or resume intent fenced to one runtime generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidentStateIntent {
    /// Target sandbox.
    pub sandbox: SandboxLocator,
    /// Exact boot expected by the caller, when already observed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_runtime_boot_id: Option<RuntimeBootId>,
    /// Expected pause generation for race-free resume, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_pause_generation: Option<u64>,
    /// Guest writeback policy for pause. Resume requests leave this unset.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guest_flush: Option<microsandbox_types::GuestFlush>,
}

/// Refresh sandbox activity and its existing idle lifecycle deadline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TouchSandboxIntent {
    /// Target sandbox.
    pub sandbox: SandboxLocator,
    /// Caller observation time as Unix milliseconds.
    pub observed_at_unix_ms: u64,
}

/// Terminal result of refreshing a supervised sandbox's activity deadline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TouchSandboxResult {
    /// Agent activity sequence after the explicit touch was recorded.
    pub activity_seq: u64,
}

/// One requested fork child.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForkChild {
    /// Stable child lineage identity.
    pub sandbox_lineage_id: SandboxLineageId,
    /// Child name within the canonical home.
    pub name: String,
    /// Child-specific portable configuration patch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub patch: Option<VersionedDocument>,
}

/// One or many copy-on-write children from a supervised source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForkSandboxIntent {
    /// Source sandbox.
    pub sandbox: SandboxLocator,
    /// Explicit child identities and names.
    pub children: Vec<ForkChild>,
    /// Capture choices shared by every child in this operation.
    pub options: ForkSandboxOptions,
}

/// Options shared by every child in one capture-once fork operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForkSandboxOptions {
    /// Optional guest writeback policy before capture.
    pub guest_flush: microsandbox_types::GuestFlush,
    /// Whether to record disk content integrity in the captured closure.
    pub record_integrity: bool,
}

/// Terminal result for one requested fork child.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForkChildResult {
    /// Requested child name.
    pub name: String,
    /// Child launch failure. Omitted when the child was created.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<SupervisorError>,
}

/// Terminal result of a capture-once fork operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForkSandboxResult {
    /// One outcome per requested child in input order.
    pub children: Vec<ForkChildResult>,
}

/// Root or owned-disk compaction intent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactSandboxIntent {
    /// Target sandbox.
    pub sandbox: SandboxLocator,
    /// Whether to produce a plan without applying it.
    pub plan_only: bool,
    /// Disk selection and sealed-layer bound.
    pub options: CompactSandboxOptions,
}

/// Existing disk-compaction options carried directly on the typed supervisor wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactSandboxOptions {
    /// Root, one owned disk, or all supervisor-owned disks.
    pub target: microsandbox_types::DiskCompactionTarget,
    /// Maximum oldest sealed layers to compact, including the base.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layers: Option<u64>,
}

/// Snapshot capture bound to supervised lineage state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateSnapshotIntent {
    /// Source sandbox.
    pub sandbox: SandboxLocator,
    /// Capture and publication choices owned by the supervisor request contract.
    pub options: SnapshotCaptureOptions,
    /// Group admission mode: legacy create-or-append, brand-new group, or existing group only.
    #[serde(default, skip_serializing_if = "super::SnapshotCaptureMode::is_legacy")]
    pub capture_mode: super::SnapshotCaptureMode,
}

/// Terminal result of publishing a supervised local snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateSnapshotResult {
    /// Canonical local artifact path understood by the local snapshot backend.
    pub artifact_path: String,
    /// Head outcome recorded by the snapshot capture, when emitted by the supervisor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_update: Option<super::SnapshotHeadUpdate>,
}

/// Direct archive capture bound to supervised lineage state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateSnapshotArchiveIntent {
    /// Source sandbox.
    pub sandbox: SandboxLocator,
    /// Capture choices owned by the supervisor request contract.
    pub options: SnapshotCaptureOptions,
    /// Absolute host output path resolved by the caller before admission.
    pub output_path: String,
    /// Emit an uncompressed tar stream instead of the default compressed bundle.
    pub plain_tar: bool,
}

/// Terminal metadata for a direct supervised snapshot archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateSnapshotArchiveResult {
    /// Canonical published archive path.
    pub artifact_path: String,
    /// Digest of the canonical snapshot descriptor.
    pub descriptor_digest: String,
    /// Snapshot manifest encoded by the snapshot domain schema.
    pub manifest: VersionedDocument,
    /// User labels, directly represented by the result contract.
    pub labels: std::collections::BTreeMap<String, String>,
}

/// Restore a snapshot into a new supervised sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreSnapshotIntent {
    /// Stable child lineage identity.
    pub sandbox_lineage_id: SandboxLineageId,
    /// New sandbox name.
    pub name: String,
    /// Snapshot selector and restore options encoded by the snapshot schema.
    pub options: VersionedDocument,
    /// Non-secret host-side behavior omitted from the persisted sandbox specification.
    pub create_options: SandboxCreateOptions,
    /// Named launch isolation profile.
    pub isolation_profile: String,
}

/// Request lookup parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetRequest {
    /// Idempotency identity to query.
    pub supervisor_request_id: SupervisorRequestId,
}

/// Sandbox inspection parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectSandbox {
    /// Target sandbox.
    pub sandbox: SandboxLocator,
}

/// Paginated sandbox list parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListSandboxes {
    /// Maximum records requested from this page, capped by the server at 100.
    pub limit: u32,
    /// Opaque integrity-protected cursor from a prior page.
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "serde_bytes")]
    pub cursor: Vec<u8>,
}

/// Paginated sandbox list result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxList {
    /// Snapshot revision shared by this page.
    pub catalog_revision: u64,
    /// Sandbox projections.
    pub sandboxes: Vec<SandboxRecord>,
    /// Opaque next cursor; empty means the page is final.
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "serde_bytes")]
    pub next_cursor: Vec<u8>,
}

/// Operation lookup, cancel, or retry parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationSelector {
    /// Durable operation identity.
    pub operation_id: OperationId,
}

/// Catalog watch parameters and optional filters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchCatalog {
    /// Last fully consumed revision; emitted events are strictly newer.
    pub after_revision: u64,
    /// Restrict events to these lineages; empty means all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sandbox_lineage_ids: Vec<SandboxLineageId>,
    /// Restrict events to these operations; empty means all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operation_ids: Vec<OperationId>,
    /// Restrict events to stable families; empty means all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub event_families: Vec<String>,
}

/// Recovery details returned when a catalog watch cursor predates retained history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevisionCompactedDetails {
    /// Exclusive resume boundary still available to a watch.
    pub oldest_available_revision: u64,
    /// Revision captured by the compact current-state snapshot token.
    pub current_catalog_revision: u64,
    /// Integrity-protected cursor for the first page of the current sandbox projection.
    #[serde(with = "serde_bytes")]
    pub compact_snapshot_token: Vec<u8>,
}

/// Operation watch parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchOperationRequest {
    /// Durable operation identity.
    pub operation_id: OperationId,
    /// Last fully consumed operation progress revision.
    pub after_progress_revision: u64,
}

//--------------------------------------------------------------------------------------------------
// Types: Stream Records
//--------------------------------------------------------------------------------------------------

/// Ordered catalog event or initial snapshot boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogEvent {
    /// Strictly increasing catalog revision.
    pub catalog_revision: u64,
    /// Stable event family.
    pub event_kind: String,
    /// Changed sandbox projection, when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<SandboxRecord>,
    /// Changed operation projection, when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation: Option<OperationRecord>,
}

/// Terminal stream disposition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamDisposition {
    /// The requested finite stream completed normally.
    Completed,
    /// The remote side accepted explicit cancellation.
    Canceled,
    /// Required history was compacted before delivery completed.
    Compacted,
    /// The supervisor is draining for shutdown.
    ServerShutdown,
    /// The stream ended with a typed failure.
    Failed,
}

/// Terminal record for a catalog or operation watch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchEnd {
    /// Final catalog revision covered by the stream.
    pub final_catalog_revision: u64,
    /// Stable terminal disposition.
    pub disposition: StreamDisposition,
    /// Public terminal error for `failed`, when any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<SupervisorError>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SupervisorRequestId {
    /// Whether the bytes carry a non-nil RFC 9562 UUIDv7 version and variant.
    pub fn is_uuid_v7(self) -> bool {
        self.0.iter().any(|byte| *byte != 0) && self.0[6] >> 4 == 7 && self.0[8] >> 6 == 2
    }
}

impl OperationId {
    /// Whether the bytes carry a non-nil RFC 9562 UUIDv7 version and variant.
    pub fn is_uuid_v7(self) -> bool {
        self.0.iter().any(|byte| *byte != 0) && self.0[6] >> 4 == 7 && self.0[8] >> 6 == 2
    }
}

impl InputRequirement {
    /// Return the operation-scoped slot identity.
    pub fn slot_id(&self) -> InputSlotId {
        match self {
            Self::RegistryAuth { slot_id, .. } | Self::InlineSecret { slot_id, .. } => *slot_id,
        }
    }

    /// Stable kind stored without secret material in the supervisor catalog.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::RegistryAuth { .. } => "registry_auth",
            Self::InlineSecret { .. } => "inline_secret",
        }
    }

    /// Validate non-secret requirement invariants.
    pub fn validate(&self) -> bool {
        self.slot_id().0 != 0
            && match self {
                Self::RegistryAuth {
                    registry_reference, ..
                } => !registry_reference.is_empty(),
                Self::InlineSecret { .. } => true,
            }
    }
}

impl TransientInput {
    /// Return the requirement slot receiving this value.
    pub fn slot_id(&self) -> InputSlotId {
        match self {
            Self::RegistryAuth { slot_id, .. } | Self::InlineSecret { slot_id, .. } => *slot_id,
        }
    }

    /// Stable kind matched against the durable requirement.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::RegistryAuth { .. } => "registry_auth",
            Self::InlineSecret { .. } => "inline_secret",
        }
    }

    /// Number of raw sensitive bytes charged to supervisor-wide capacity.
    pub fn sensitive_bytes(&self) -> usize {
        match self {
            Self::RegistryAuth { auth, .. } => auth.username.len() + auth.password.len(),
            Self::InlineSecret { value, .. } => value.len(),
        }
    }
}

impl TransientInputDelivery {
    /// Validate process-local identity, unique slots, and the per-delivery secret ceiling.
    pub fn validate(&self) -> bool {
        const MAX_SECRET_BYTES: usize = 192 * 1024;

        if self.input_delivery_id.0.iter().all(|byte| *byte == 0) || self.inputs.is_empty() {
            return false;
        }
        let mut slots = std::collections::HashSet::with_capacity(self.inputs.len());
        self.inputs.iter().all(|input| {
            input.slot_id().0 != 0
                && slots.insert(input.slot_id())
                && !matches!(input, TransientInput::InlineSecret { value, .. } if value.is_empty())
        }) && self
            .inputs
            .iter()
            .map(TransientInput::sensitive_bytes)
            .sum::<usize>()
            <= MAX_SECRET_BYTES
    }
}

impl<T> DurableMutation<T> {
    /// Validate mutation identity plus canonical, unique input requirements.
    pub fn validate(&self) -> bool {
        let mut slots = std::collections::HashSet::with_capacity(self.input_requirements.len());
        self.mutation.validate()
            && self
                .input_requirements
                .iter()
                .all(|requirement| requirement.validate() && slots.insert(requirement.slot_id()))
            && self
                .input_requirements
                .windows(2)
                .all(|pair| pair[0].slot_id().0 < pair[1].slot_id().0)
    }
}

impl<T> MutationSubmission<T> {
    /// Validate durable intent plus every supplied transient slot against its declaration.
    pub fn validate(&self) -> bool {
        self.durable.validate()
            && self.transient_inputs.as_ref().is_none_or(|delivery| {
                delivery.validate()
                    && delivery.inputs.iter().all(|input| {
                        self.durable.input_requirements.iter().any(|requirement| {
                            requirement.slot_id() == input.slot_id()
                                && requirement.kind() == input.kind()
                        })
                    })
            })
    }
}

impl std::fmt::Debug for SensitiveRegistryAuth {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SensitiveRegistryAuth([REDACTED])")
    }
}

impl std::fmt::Debug for TransientInput {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InlineSecret { slot_id, .. } => formatter
                .debug_struct("InlineSecret")
                .field("slot_id", slot_id)
                .finish_non_exhaustive(),
            Self::RegistryAuth { slot_id, .. } => formatter
                .debug_struct("RegistryAuth")
                .field("slot_id", slot_id)
                .field("auth", &"[REDACTED]")
                .finish(),
        }
    }
}

impl std::fmt::Debug for TransientInputDelivery {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TransientInputDelivery")
            .field("input_delivery_id", &self.input_delivery_id)
            .field("input_count", &self.inputs.len())
            .field("inputs", &"[REDACTED]")
            .finish()
    }
}

impl<T: std::fmt::Debug> std::fmt::Debug for MutationSubmission<T> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MutationSubmission")
            .field("durable", &self.durable)
            .field(
                "transient_inputs",
                &self.transient_inputs.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl std::fmt::Debug for ProvideOperationInputs {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProvideOperationInputs")
            .field("operation_id", &self.operation_id)
            .field(
                "origin_supervisor_request_id",
                &self.origin_supervisor_request_id,
            )
            .field("delivery", &"[REDACTED]")
            .finish()
    }
}

impl<T> Mutation<T> {
    /// Validate invariants shared by every mutating supervisor request.
    pub fn validate(&self) -> bool {
        self.supervisor_request_id.is_uuid_v7()
    }
}
