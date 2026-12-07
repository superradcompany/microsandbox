import {
  MAX_FRAME_SIZE, WireError, readArray, readBool, readBytes, readRecord, readText, readUint, required,
} from "@microsandbox/protocol-client";

export const SUPERVISOR_MAGIC = Uint8Array.of(0x4d, 0x53, 0x42, 0x53);
export const MIN_SUPERVISOR_GENERATION = 1;
export const SUPERVISOR_GENERATION = 1;
export const SUPERVISOR_HANDSHAKE_GENERATION = 1;
export const SUPERVISOR_PROTOCOL = "msb.supervisor";
export const MAX_SUPERVISOR_FRAME_SIZE = 1024 * 1024;
export const MAX_SUPERVISOR_HANDSHAKE_FRAME_SIZE = 16 * 1024;
export const DEFAULT_SUPERVISOR_FRAME_SIZE = 256 * 1024;
// Negotiated concurrency ceilings; the client allocates only for admitted work.
export const DEFAULT_SUPERVISOR_MAX_IN_FLIGHT = 1_024;
export const DEFAULT_SUPERVISOR_MAX_WATCHES = 256;
export const DEFAULT_SUPERVISOR_SETUP_TIMEOUT_MS = 5_000;
export const DEFAULT_SUPERVISOR_REQUEST_TIMEOUT_MS = 30_000;

export type ClientInstanceId = Uint8Array;
export type SupervisorInstanceId = Uint8Array;
export type SandboxLineageId = Uint8Array;
export type RuntimeBootId = Uint8Array;
export type SupervisorRequestId = Uint8Array;
export type OperationId = Uint8Array;
export type InputDeliveryId = Uint8Array;
export type InputSlotId = number;
export type HomeDigest = Uint8Array;
export type SupervisorHostPolicy = ReadonlyMap<string, Uint8Array>;

export type SupervisorLimits = { max_frame_size: number; max_in_flight: number; max_watches: number };
export type LaunchProfile = "autostarted" | "explicit" | "service_managed";
export type SupervisorHello = {
  protocol: string; min_generation: number; max_generation: number; implementation_version: string;
  client_instance_id: ClientInstanceId; canonical_home_digest: HomeDigest;
  requested_limits: SupervisorLimits; resume_catalog_revision?: bigint;
};
export type SupervisorWelcome = {
  protocol: string; generation: number; implementation_version: string;
  supervisor_instance_id: SupervisorInstanceId; canonical_home_digest: HomeDigest;
  host_policy: SupervisorHostPolicy;
  effective_limits: SupervisorLimits; current_catalog_revision: bigint;
  oldest_catalog_revision: bigint; launch_profile: LaunchProfile;
};
export type VersionedDocument = { schema_generation: number; cbor: Uint8Array };
// The construction document separates operation-only authority from persisted domain values.
// Spec and CallerPatch are supplied by the domain codec; they are not interchangeable with
// the flattened persisted SDK configuration. In particular, CBOR interface IPs are octet arrays.
export type RestoreResourceChoices = {
  allow_missing: boolean; inherit: boolean; captured: readonly string[]; mapped: readonly string[];
};
export type RestoreSource = { kind: "id" | "path" | "selector"; value: string };
export type RestoreConstruction = {
  source: RestoreSource; disk_only: boolean; cow_memory: boolean; base: string | null;
};
export type InitialWorkload =
  | { kind: "none" } | { kind: "background" }
  | { kind: "foreground"; command: readonly string[] | null };
export type OriginalCommand =
  | { kind: "unchanged" } | { kind: "restore"; command: readonly string[] | null };
export type SandboxConstruction<Spec, CallerPatch> = {
  spec: Spec; caller: CallerPatch | null; resources: RestoreResourceChoices;
  external_mount_policy: "strict" | "relaxed"; restore: RestoreConstruction | null;
  workload: InitialWorkload; original_command: OriginalCommand;
  init_owns_workload: boolean; init_workload_arg_count: number;
};
export type SandboxLocator =
  | { kind: "lineage"; lineage_id: SandboxLineageId }
  | { kind: "name"; name: string };
export type Mutation<T> = { supervisor_request_id: SupervisorRequestId; expected_catalog_revision?: bigint; intent: T };
export type InputRequirement = { kind: "registry_auth"; slot_id: InputSlotId; registry_reference: string } | { kind: "inline_secret"; slot_id: InputSlotId };
export type SensitiveRegistryAuth = { username: string; password: string };
export type TransientInput = { kind: "registry_auth"; slot_id: InputSlotId; auth: SensitiveRegistryAuth } | { kind: "inline_secret"; slot_id: InputSlotId; value: string };
export type TransientInputDelivery = { input_delivery_id: InputDeliveryId; inputs: readonly TransientInput[] };
export type DurableMutation<T> = { mutation: Mutation<T>; input_requirements?: readonly InputRequirement[] };
export type MutationSubmission<T> = { durable: DurableMutation<T>; transient_inputs?: TransientInputDelivery };
export type ProvideOperationInputs = {
  operation_id: OperationId; origin_supervisor_request_id: SupervisorRequestId; delivery: TransientInputDelivery;
};
export type LocalControlMode = "direct" | "supervised";
export type DesiredSandboxState = "stopped" | "running" | "absent";
export type ObservedSandboxState = "absent" | "creating" | "starting" | "running" | "paused" | "stopping" | "stopped" | "recovering" | "failed" | "uncertain" | "removing";
export type OperationLifecycle = "pending" | "running" | "blocked" | "recovering" | "succeeded" | "failed" | "canceled" | "superseded";
export type RetryClass = "never" | "after_inspect" | "same_request" | "after_revision" | "after_operator_action";
export type SafeAction = "none" | "inspect" | "retry_same_request" | "wait_for_revision" | "operator_action" | "resubmit_inputs";
export type SupervisorError = { code: string; retry_class: RetryClass; safe_action: SafeAction; message: string; details?: Uint8Array };
export type SupervisorObligations = {
  active_runtimes: bigint; non_terminal_operations: bigint; restart_obligations: bigint;
  leases: bigint; cleanup_obligations: bigint; authority_recovery: bigint;
};
export type SupervisorStatus = {
  supervisor_instance_id: SupervisorInstanceId; launch_profile: LaunchProfile; catalog_revision: bigint;
  oldest_catalog_revision: bigint; sandbox_count: bigint; running_count: bigint;
  obligations: SupervisorObligations; reconciled: boolean; draining: boolean; shutdown_eligible: boolean;
};
export type SupervisorCapabilities = {
  request_kinds: readonly string[]; isolation_profiles: readonly string[]; host_features: readonly string[];
  sandbox_spec_generation: number; operation_result_generation: number;
};
export type StopSupervisorIntent = { supervisor_request_id: SupervisorRequestId };
export type StopSupervisorResult = { accepted: boolean; obligations: SupervisorObligations };
export type RuntimeEndpoints = { agent: string; metrics?: string; logs?: string };
export type SandboxRecord = {
  lineage_id: SandboxLineageId; name: string; control_mode: LocalControlMode;
  desired_state: DesiredSandboxState; observed_state: ObservedSandboxState; intent_revision: bigint;
  desired_config_generation: bigint; runtime_boot_id?: RuntimeBootId; endpoints?: RuntimeEndpoints;
  isolation_profile: string; active_operation_id?: OperationId; recovery_error?: SupervisorError;
  jail_limits_requested?: JailLimitRequest; jail_limits_applied?: JailLimitRequest;
  catalog_revision: bigint;
};
export type OperationAction = "cancel" | "retry" | "inspect" | "operator_action" | "resubmit_inputs";
export type OperationRecord = {
  operation_id: OperationId; origin_supervisor_request_id: SupervisorRequestId; kind: string;
  sandbox_lineage_id?: SandboxLineageId; intent_revision?: bigint; lifecycle: OperationLifecycle;
  current_phase: string; progress_revision: bigint; progress?: VersionedDocument;
  error?: SupervisorError; result?: VersionedDocument; safe_actions?: readonly OperationAction[];
  catalog_revision: bigint;
};
export type RequestDispositionKind = "accepted" | "rejected";
export type RequestDisposition = {
  supervisor_request_id: SupervisorRequestId; request_kind: string; disposition: RequestDispositionKind;
  operation_id?: OperationId; recorded_catalog_revision: bigint; current_catalog_revision: bigint;
  response?: VersionedDocument; error?: SupervisorError; retained_until_unix_ms?: bigint;
};
export type OperationAccepted = {
  operation_id: OperationId; supervisor_request_id: SupervisorRequestId; sandbox_lineage_id: SandboxLineageId;
  intent_revision: bigint; catalog_revision: bigint; lifecycle: OperationLifecycle; current_phase: string;
  already_terminal: boolean;
};
export type SandboxCreateOptions = {
  jail_limits?: JailLimitRequest;
  registry_anonymous?: boolean;
  registry_insecure: boolean; registry_ca_certs?: readonly Uint8Array[];
  replace_existing: boolean; replace_timeout_ms: bigint;
};
export type JailLimitRequest = {
  runtime_scratch_mib?: number; max_tasks?: number; max_open_files?: number;
  cpu_quota_millicores?: number; cpu_weight?: number;
  disk_read_bytes_per_sec?: bigint;
  disk_read_iops?: bigint;
};
export type CreateSandboxIntent = {
  sandbox_lineage_id: SandboxLineageId; name: string; spec: VersionedDocument;
  create_options: SandboxCreateOptions; isolation_profile: string;
};
export type SandboxActionIntent = { sandbox: SandboxLocator };
export type RestartSandboxIntent = { sandbox: SandboxLocator; force: boolean; timeout_ms: bigint; detached: boolean };
export type StartSandboxIntent = { sandbox: SandboxLocator; control_mode?: LocalControlMode; isolation_profile?: string };
export type ModificationPolicy = "no_restart" | "next_start" | "restart";
export type ModifySandboxIntent = { sandbox: SandboxLocator; patch: VersionedDocument; apply_policy: ModificationPolicy; track_resize?: boolean };
export type ResidentStateIntent = { sandbox: SandboxLocator; expected_runtime_boot_id?: RuntimeBootId; expected_pause_generation?: bigint; guest_flush?: "auto" | "required" | "skip" };
export type TouchSandboxIntent = { sandbox: SandboxLocator; observed_at_unix_ms: bigint };
export type TouchSandboxResult = { activity_seq: bigint };
export type ForkChild = { sandbox_lineage_id: SandboxLineageId; name: string; patch?: VersionedDocument };
export type ForkSandboxIntent = { sandbox: SandboxLocator; children: readonly ForkChild[]; options: ForkSandboxOptions };
export type ForkSandboxOptions = { guest_flush: "auto" | "required" | "skip"; record_integrity: boolean };
export type ForkChildResult = { name: string; error?: SupervisorError };
export type ForkSandboxResult = { children: readonly ForkChildResult[] };
export type DiskCompactionTarget = { kind: "all" } | { kind: "root" } | { kind: "disk"; guest_path: string };
export type CompactSandboxOptions = { target: DiskCompactionTarget; layers?: bigint };
export type CompactSandboxIntent = { sandbox: SandboxLocator; plan_only: boolean; options: CompactSandboxOptions };
export type SnapshotCaptureOptions = {
  guest_flush: "auto" | "required" | "skip"; name: string; group: string | null;
  dest_dir: string | null; labels: readonly (readonly [string, string])[];
  force: boolean; record_integrity: boolean; full: boolean;
};
export type SnapshotHeadUpdateReason =
  | "initialized" | "fast_forwarded" | "selected" | "unchanged" | "diverged"
  | "unknown_ancestry" | "ambiguous_candidates" | "cleared" | "parent_selected";
export type SnapshotHeadUpdate = {
  group: string; previous?: string; head?: string; reason: SnapshotHeadUpdateReason; changed: boolean;
};
export type SnapshotCaptureMode = "legacy" | "new_group" | "existing_group";
export type CreateSnapshotIntent = { sandbox: SandboxLocator; options: SnapshotCaptureOptions; capture_mode?: SnapshotCaptureMode };
export type CreateSnapshotResult = { artifact_path: string; head_update?: SnapshotHeadUpdate };
export type CreateSnapshotArchiveIntent = { sandbox: SandboxLocator; options: SnapshotCaptureOptions; output_path: string; plain_tar: boolean };
export type CreateSnapshotArchiveResult = { artifact_path: string; descriptor_digest: string; manifest: VersionedDocument; labels: Readonly<Record<string, string>> };
export type RestoreSnapshotIntent = {
  sandbox_lineage_id: SandboxLineageId; name: string; options: VersionedDocument;
  create_options: SandboxCreateOptions; isolation_profile: string;
};
export type GetRequest = { supervisor_request_id: SupervisorRequestId };
export type InspectSandbox = { sandbox: SandboxLocator };
export type ListSandboxes = { limit: number; cursor?: Uint8Array };
export type SandboxList = { catalog_revision: bigint; sandboxes: readonly SandboxRecord[]; next_cursor?: Uint8Array };
export type OperationSelector = { operation_id: OperationId };
export type WatchCatalog = { after_revision: bigint; sandbox_lineage_ids?: readonly SandboxLineageId[]; operation_ids?: readonly OperationId[]; event_families?: readonly string[] };
export type RevisionCompactedDetails = { oldest_available_revision: bigint; current_catalog_revision: bigint; compact_snapshot_token: Uint8Array };
export type WatchOperationRequest = { operation_id: OperationId; after_progress_revision: bigint };
export type CatalogEvent = { catalog_revision: bigint; event_kind: string; sandbox?: SandboxRecord; operation?: OperationRecord };
export type StreamDisposition = "completed" | "canceled" | "compacted" | "server_shutdown" | "failed";
export type WatchEnd = { final_catalog_revision: bigint; disposition: StreamDisposition; error?: SupervisorError };

export const SupervisorMessageType = {
  Hello: "supervisor.hello", Welcome: "supervisor.welcome", Error: "supervisor.error",
  Status: "supervisor.status", StatusResult: "supervisor.status.result",
  Capabilities: "supervisor.capabilities", CapabilitiesResult: "supervisor.capabilities.result",
  Stop: "supervisor.stop", StopResult: "supervisor.stop.result",
  Watch: "supervisor.watch", Event: "supervisor.event", WatchEnd: "supervisor.watch.end",
  RequestGet: "request.get", RequestGetResult: "request.get.result",
  SandboxCreate: "sandbox.create", SandboxCreateLimited: "sandbox.create.limited", SandboxStart: "sandbox.start", SandboxStop: "sandbox.stop",
  SandboxDrain: "sandbox.drain",
  SandboxKill: "sandbox.kill", SandboxRestart: "sandbox.restart", SandboxRemove: "sandbox.remove",
  SandboxModify: "sandbox.modify", SandboxPause: "sandbox.pause", SandboxResume: "sandbox.resume",
  SandboxTouch: "sandbox.touch", SandboxFork: "sandbox.fork", SandboxCompact: "sandbox.compact",
  SandboxInspect: "sandbox.inspect",
  SandboxInspectResult: "sandbox.inspect.result", SandboxList: "sandbox.list",
  SandboxListResult: "sandbox.list.result", SnapshotCreate: "snapshot.create",
  SnapshotCreateArchive: "snapshot.create_archive",
  SnapshotRestore: "snapshot.restore", SnapshotRestoreLimited: "snapshot.restore.limited", OperationAccepted: "operation.accepted",
  OperationGet: "operation.get", OperationGetResult: "operation.get.result",
  OperationWatch: "operation.watch", OperationEvent: "operation.event",
  OperationWatchEnd: "operation.watch.end", OperationCancel: "operation.cancel",
  OperationRetry: "operation.retry", OperationProvideInputs: "operation.provide_inputs",
  OperationActionResult: "operation.action.result",
} as const;

const uint = (fields: Map<string, Uint8Array>, name: string, bits: 8 | 32 | 64): bigint => readUint(required(fields, name), bits);
const text = (fields: Map<string, Uint8Array>, name: string): string => readText(required(fields, name));
const bytes = (fields: Map<string, Uint8Array>, name: string, length: number): Uint8Array => {
  const value = readBytes(required(fields, name));
  if (value.length !== length) throw new WireError("invalid_record");
  return value;
};

export function checkedUint(value: number | bigint, bits: 8 | 32 | 64): bigint {
  if (typeof value !== "bigint" && (typeof value !== "number" || !Number.isSafeInteger(value))) throw new WireError("invalid_record");
  const integer = BigInt(value);
  if (integer < 0n || integer >= (1n << BigInt(bits))) throw new WireError("invalid_record");
  return integer;
}

export function validateLimits(limits: SupervisorLimits): void {
  checkedUint(limits.max_frame_size, 32); checkedUint(limits.max_in_flight, 32); checkedUint(limits.max_watches, 32);
  if (limits.max_frame_size < 5 || limits.max_frame_size > MAX_SUPERVISOR_FRAME_SIZE
      || limits.max_in_flight < 1 || limits.max_watches < 1 || limits.max_watches > limits.max_in_flight) throw new WireError("invalid_record");
}

export function validateHello(hello: SupervisorHello): void {
  validateLimits(hello.requested_limits);
  checkedUint(hello.min_generation, 8); checkedUint(hello.max_generation, 8);
  if (hello.protocol !== SUPERVISOR_PROTOCOL || hello.min_generation < 1
      || hello.min_generation > hello.max_generation
      || hello.implementation_version.length === 0 || hello.client_instance_id.length !== 16
      || hello.canonical_home_digest.length !== 32) throw new WireError("invalid_record");
}

export function decodeWelcome(payload: Uint8Array, hello: SupervisorHello): SupervisorWelcome {
  const fields = readRecord(payload);
  const limitsFields = readRecord(required(fields, "effective_limits"));
  const effective_limits = {
    max_frame_size: Number(uint(limitsFields, "max_frame_size", 32)),
    max_in_flight: Number(uint(limitsFields, "max_in_flight", 32)),
    max_watches: Number(uint(limitsFields, "max_watches", 32)),
  };
  const profile = text(fields, "launch_profile");
  const fingerprints = readRecord(required(fields, "host_policy"));
  const host_policy = new Map([...fingerprints.keys()].map(key => [key, bytes(fingerprints, key, 32)] as const));
  if (profile !== "autostarted" && profile !== "explicit" && profile !== "service_managed") throw new WireError("invalid_record");
  const welcome: SupervisorWelcome = {
    protocol: text(fields, "protocol"), generation: Number(uint(fields, "generation", 8)),
    implementation_version: text(fields, "implementation_version"),
    supervisor_instance_id: bytes(fields, "supervisor_instance_id", 16),
    canonical_home_digest: bytes(fields, "canonical_home_digest", 32), host_policy, effective_limits,
    current_catalog_revision: uint(fields, "current_catalog_revision", 64),
    oldest_catalog_revision: uint(fields, "oldest_catalog_revision", 64), launch_profile: profile,
  };
  validateLimits(welcome.effective_limits);
  if (welcome.protocol !== SUPERVISOR_PROTOCOL || welcome.generation < hello.min_generation
      || welcome.generation > hello.max_generation || welcome.implementation_version.length === 0
      || !welcome.canonical_home_digest.every((byte, index) => byte === hello.canonical_home_digest[index])
      || welcome.effective_limits.max_frame_size > hello.requested_limits.max_frame_size
      || welcome.effective_limits.max_in_flight > hello.requested_limits.max_in_flight
      || welcome.effective_limits.max_watches > hello.requested_limits.max_watches
      || welcome.oldest_catalog_revision > welcome.current_catalog_revision) throw new WireError("invalid_record");
  return welcome;
}

export function decodeSupervisorError(payload: Uint8Array): SupervisorError {
  const fields = readRecord(payload);
  const retry = text(fields, "retry_class");
  const safeAction = text(fields, "safe_action");
  return {
    code: text(fields, "code"),
    retry_class: oneOf(retry, ["never", "after_inspect", "same_request", "after_revision", "after_operator_action"] as const),
    safe_action: oneOf(safeAction, ["none", "inspect", "retry_same_request", "wait_for_revision", "operator_action", "resubmit_inputs"] as const),
    message: text(fields, "message"),
    ...(fields.has("details") ? { details: readBytes(required(fields, "details")) } : {}),
  };
}

export function decodeRevisionCompactedDetails(payload: Uint8Array): RevisionCompactedDetails {
  const fields = readRecord(payload);
  return {
    oldest_available_revision: uint(fields, "oldest_available_revision", 64),
    current_catalog_revision: uint(fields, "current_catalog_revision", 64),
    compact_snapshot_token: readBytes(required(fields, "compact_snapshot_token")),
  };
}

const optionalBytes = (fields: Map<string, Uint8Array>, name: string, length: number): Uint8Array | undefined =>
  fields.has(name) ? bytes(fields, name, length) : undefined;
const oneOf = <T extends string>(value: string, choices: readonly T[]): T => {
  if (!choices.includes(value as T)) throw new WireError("invalid_record");
  return value as T;
};

const decodeDocument = (payload: Uint8Array): VersionedDocument => {
  const fields = readRecord(payload);
  return { schema_generation: Number(uint(fields, "schema_generation", 32)), cbor: readBytes(required(fields, "cbor")) };
};

const decodeLaunchProfile = (value: string): LaunchProfile =>
  oneOf(value, ["autostarted", "explicit", "service_managed"] as const);

export function decodeSupervisorStatus(payload: Uint8Array): SupervisorStatus {
  const fields = readRecord(payload);
  const obligations = readRecord(required(fields, "obligations"));
  return {
    supervisor_instance_id: bytes(fields, "supervisor_instance_id", 16),
    launch_profile: decodeLaunchProfile(text(fields, "launch_profile")),
    catalog_revision: uint(fields, "catalog_revision", 64),
    oldest_catalog_revision: uint(fields, "oldest_catalog_revision", 64),
    sandbox_count: uint(fields, "sandbox_count", 64), running_count: uint(fields, "running_count", 64),
    obligations: {
      active_runtimes: uint(obligations, "active_runtimes", 64),
      non_terminal_operations: uint(obligations, "non_terminal_operations", 64),
      restart_obligations: uint(obligations, "restart_obligations", 64),
      leases: uint(obligations, "leases", 64),
      cleanup_obligations: uint(obligations, "cleanup_obligations", 64),
      authority_recovery: uint(obligations, "authority_recovery", 64),
    },
    reconciled: readBool(required(fields, "reconciled")), draining: readBool(required(fields, "draining")),
    shutdown_eligible: readBool(required(fields, "shutdown_eligible")),
  };
}

export function decodeSupervisorCapabilities(payload: Uint8Array): SupervisorCapabilities {
  const fields = readRecord(payload);
  return {
    request_kinds: readArray(required(fields, "request_kinds")).map(readText),
    isolation_profiles: readArray(required(fields, "isolation_profiles")).map(readText),
    host_features: readArray(required(fields, "host_features")).map(readText),
    sandbox_spec_generation: Number(uint(fields, "sandbox_spec_generation", 32)),
    operation_result_generation: Number(uint(fields, "operation_result_generation", 32)),
  };
}

export function decodeStopSupervisorResult(payload: Uint8Array): StopSupervisorResult {
  const fields = readRecord(payload);
  const obligations = readRecord(required(fields, "obligations"));
  return {
    accepted: readBool(required(fields, "accepted")),
    obligations: {
      active_runtimes: uint(obligations, "active_runtimes", 64),
      non_terminal_operations: uint(obligations, "non_terminal_operations", 64),
      restart_obligations: uint(obligations, "restart_obligations", 64),
      leases: uint(obligations, "leases", 64),
      cleanup_obligations: uint(obligations, "cleanup_obligations", 64),
      authority_recovery: uint(obligations, "authority_recovery", 64),
    },
  };
}

function decodeJailLimits(payload: Uint8Array): JailLimitRequest {
  const fields = readRecord(payload);
  const limits: JailLimitRequest = {};
  for (const key of ["runtime_scratch_mib", "max_tasks", "max_open_files", "cpu_quota_millicores", "cpu_weight"] as const) {
    if (fields.has(key)) limits[key] = Number(uint(fields, key, 32));
  }
  for (const key of ["disk_read_bytes_per_sec", "disk_read_iops"] as const) {
    if (fields.has(key)) limits[key] = uint(fields, key, 64);
  }
  return limits;
}

export function decodeSandboxRecord(payload: Uint8Array): SandboxRecord {
  const fields = readRecord(payload);
  let endpoints: RuntimeEndpoints | undefined;
  if (fields.has("endpoints")) {
    const endpointFields = readRecord(required(fields, "endpoints"));
    endpoints = {
      agent: text(endpointFields, "agent"),
      ...(endpointFields.has("metrics") ? { metrics: text(endpointFields, "metrics") } : {}),
      ...(endpointFields.has("logs") ? { logs: text(endpointFields, "logs") } : {}),
    };
  }
  return {
    lineage_id: bytes(fields, "lineage_id", 16), name: text(fields, "name"),
    control_mode: oneOf(text(fields, "control_mode"), ["direct", "supervised"] as const),
    desired_state: oneOf(text(fields, "desired_state"), ["stopped", "running", "absent"] as const),
    observed_state: oneOf(text(fields, "observed_state"), ["absent", "creating", "starting", "running", "paused", "stopping", "stopped", "recovering", "failed", "uncertain", "removing"] as const),
    intent_revision: uint(fields, "intent_revision", 64),
    desired_config_generation: uint(fields, "desired_config_generation", 64),
    ...(fields.has("runtime_boot_id") ? { runtime_boot_id: optionalBytes(fields, "runtime_boot_id", 16) } : {}),
    ...(endpoints ? { endpoints } : {}),
    isolation_profile: text(fields, "isolation_profile"),
    ...(fields.has("jail_limits_requested") ? { jail_limits_requested: decodeJailLimits(required(fields, "jail_limits_requested")) } : {}),
    ...(fields.has("jail_limits_applied") ? { jail_limits_applied: decodeJailLimits(required(fields, "jail_limits_applied")) } : {}),
    ...(fields.has("active_operation_id") ? { active_operation_id: optionalBytes(fields, "active_operation_id", 16) } : {}),
    ...(fields.has("recovery_error") ? { recovery_error: decodeSupervisorError(required(fields, "recovery_error")) } : {}),
    catalog_revision: uint(fields, "catalog_revision", 64),
  };
}

export function decodeOperationRecord(payload: Uint8Array): OperationRecord {
  const fields = readRecord(payload);
  return {
    operation_id: bytes(fields, "operation_id", 16),
    origin_supervisor_request_id: bytes(fields, "origin_supervisor_request_id", 16),
    kind: text(fields, "kind"),
    ...(fields.has("sandbox_lineage_id") ? { sandbox_lineage_id: optionalBytes(fields, "sandbox_lineage_id", 16) } : {}),
    ...(fields.has("intent_revision") ? { intent_revision: uint(fields, "intent_revision", 64) } : {}),
    lifecycle: oneOf(text(fields, "lifecycle"), ["pending", "running", "blocked", "recovering", "succeeded", "failed", "canceled", "superseded"] as const),
    current_phase: text(fields, "current_phase"), progress_revision: uint(fields, "progress_revision", 64),
    ...(fields.has("progress") ? { progress: decodeDocument(required(fields, "progress")) } : {}),
    ...(fields.has("error") ? { error: decodeSupervisorError(required(fields, "error")) } : {}),
    ...(fields.has("result") ? { result: decodeDocument(required(fields, "result")) } : {}),
    ...(fields.has("safe_actions") ? { safe_actions: readArray(required(fields, "safe_actions")).map(value => oneOf(readText(value), ["cancel", "retry", "inspect", "operator_action", "resubmit_inputs"] as const)) } : {}),
    catalog_revision: uint(fields, "catalog_revision", 64),
  };
}

export function decodeRequestDisposition(payload: Uint8Array): RequestDisposition {
  const fields = readRecord(payload);
  return {
    supervisor_request_id: bytes(fields, "supervisor_request_id", 16),
    request_kind: text(fields, "request_kind"),
    disposition: oneOf(text(fields, "disposition"), ["accepted", "rejected"] as const),
    ...(fields.has("operation_id") ? { operation_id: optionalBytes(fields, "operation_id", 16) } : {}),
    recorded_catalog_revision: uint(fields, "recorded_catalog_revision", 64),
    current_catalog_revision: uint(fields, "current_catalog_revision", 64),
    ...(fields.has("response") ? { response: decodeDocument(required(fields, "response")) } : {}),
    ...(fields.has("error") ? { error: decodeSupervisorError(required(fields, "error")) } : {}),
    ...(fields.has("retained_until_unix_ms") ? { retained_until_unix_ms: uint(fields, "retained_until_unix_ms", 64) } : {}),
  };
}

export function decodeOperationAccepted(payload: Uint8Array): OperationAccepted {
  const fields = readRecord(payload);
  return {
    operation_id: bytes(fields, "operation_id", 16),
    supervisor_request_id: bytes(fields, "supervisor_request_id", 16),
    sandbox_lineage_id: bytes(fields, "sandbox_lineage_id", 16),
    intent_revision: uint(fields, "intent_revision", 64), catalog_revision: uint(fields, "catalog_revision", 64),
    lifecycle: oneOf(text(fields, "lifecycle"), ["pending", "running", "blocked", "recovering", "succeeded", "failed", "canceled", "superseded"] as const),
    current_phase: text(fields, "current_phase"), already_terminal: readBool(required(fields, "already_terminal")),
  };
}

export function decodeSandboxList(payload: Uint8Array): SandboxList {
  const fields = readRecord(payload);
  return {
    catalog_revision: uint(fields, "catalog_revision", 64),
    sandboxes: readArray(required(fields, "sandboxes")).map(decodeSandboxRecord),
    ...(fields.has("next_cursor") ? { next_cursor: readBytes(required(fields, "next_cursor")) } : {}),
  };
}

export function decodeCatalogEventPayload(payload: Uint8Array): CatalogEvent {
  const fields = readRecord(payload);
  return {
    catalog_revision: uint(fields, "catalog_revision", 64),
    event_kind: text(fields, "event_kind"),
    ...(fields.has("sandbox") ? { sandbox: decodeSandboxRecord(required(fields, "sandbox")) } : {}),
    ...(fields.has("operation") ? { operation: decodeOperationRecord(required(fields, "operation")) } : {}),
  };
}

export function decodeWatchEndPayload(payload: Uint8Array): WatchEnd {
  const fields = readRecord(payload);
  return {
    final_catalog_revision: uint(fields, "final_catalog_revision", 64),
    disposition: oneOf(text(fields, "disposition"), ["completed", "canceled", "compacted", "server_shutdown", "failed"] as const),
    ...(fields.has("error") ? { error: decodeSupervisorError(required(fields, "error")) } : {}),
  };
}

if (MAX_SUPERVISOR_FRAME_SIZE > MAX_FRAME_SIZE) throw new Error("supervisor frame ceiling exceeds shared framing ceiling");
