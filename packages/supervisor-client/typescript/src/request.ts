import {
  encodedMessage, encodeRecord, readRecord, WireError, type EncodedMessage, type InboundFrame, type Request,
} from "@microsandbox/protocol-client";
import { SupervisorClientError } from "./error.js";
import {
  decodeCatalogEventPayload, decodeOperationAccepted, decodeOperationRecord,
  decodeRequestDisposition, decodeSandboxList, decodeSandboxRecord, decodeStopSupervisorResult,
  decodeSupervisorCapabilities,
  decodeSupervisorError, decodeSupervisorStatus, decodeWatchEndPayload,
  type CatalogEvent, type CompactSandboxIntent, type CreateSandboxIntent,
  type CreateSnapshotArchiveIntent, type CreateSnapshotIntent,
  type ForkSandboxIntent, type GetRequest, type InspectSandbox, type ListSandboxes,
  type ModifySandboxIntent, type Mutation, type MutationSubmission, type OperationAccepted,
  type OperationRecord, type OperationSelector, type ProvideOperationInputs, type RequestDisposition,
  type ResidentStateIntent, type RestartSandboxIntent, type RestoreSnapshotIntent,
  type SandboxActionIntent, type SandboxList, type SandboxRecord,
  type StartSandboxIntent, type StopSupervisorIntent, type StopSupervisorResult,
  type SupervisorCapabilities, type SupervisorStatus,
  type TouchSandboxIntent, type WatchCatalog, type WatchEnd, type WatchOperationRequest,
} from "./records.js";

function checked<T>(frame: InboundFrame, name: string, decode: (payload: Uint8Array) => T, terminal = true): T {
  const invalid = () => new SupervisorClientError("invalid_response", frame);
  if (frame.protocolVersion !== 1 || frame.id === 0) throw invalid();
  if (frame.type === "supervisor.error") {
    if (!frame.isTerminal() || frame.flags !== 1) throw invalid();
    try { throw new SupervisorClientError("peer", frame, decodeSupervisorError(frame.payload)); }
    catch (error) { if (error instanceof SupervisorClientError) throw error; throw invalid(); }
  }
  if (frame.type !== name || frame.isTerminal() !== terminal || frame.flags !== (terminal ? 1 : 0)) throw invalid();
  try { readRecord(frame.payload); return decode(frame.payload); } catch { throw invalid(); }
}

abstract class Unary<T> implements Request<T> {
  readonly #payload: Uint8Array;
  constructor(
    readonly requestName: string, readonly responseName: string, payload: object,
    readonly decodePayload: (payload: Uint8Array) => T,
  ) { this.#payload = encodeRecord(payload); }
  message(): EncodedMessage { return encodedMessage(this.requestName, Uint8Array.from(this.#payload)); }
  decode(frame: InboundFrame): T { return checked(frame, this.responseName, this.decodePayload); }
}

function mutation<T>(value: Mutation<T>): Mutation<T> {
  const id = value.supervisor_request_id;
  if (id.length !== 16 || id[6]! >> 4 !== 7 || id[8]! >> 6 !== 2) throw new WireError("invalid_record");
  return value;
}

function submission<T>(value: MutationSubmission<T>): MutationSubmission<T> {
  mutation(value.durable.mutation);
  return value;
}

export class GetSupervisorStatus extends Unary<SupervisorStatus> {
  constructor() { super("supervisor.status", "supervisor.status.result", {}, decodeSupervisorStatus); }
}
export class GetSupervisorCapabilities extends Unary<SupervisorCapabilities> {
  constructor() { super("supervisor.capabilities", "supervisor.capabilities.result", {}, decodeSupervisorCapabilities); }
}
export class StopSupervisor extends Unary<StopSupervisorResult> {
  constructor(value: StopSupervisorIntent) { super("supervisor.stop", "supervisor.stop.result", value, decodeStopSupervisorResult); }
}
export class LookupRequest extends Unary<RequestDisposition> {
  constructor(value: GetRequest) { super("request.get", "request.get.result", value, decodeRequestDisposition); }
}
export class GetSandbox extends Unary<SandboxRecord> {
  constructor(value: InspectSandbox) { super("sandbox.inspect", "sandbox.inspect.result", value, decodeSandboxRecord); }
}
export class GetSandboxes extends Unary<SandboxList> {
  constructor(value: ListSandboxes) { super("sandbox.list", "sandbox.list.result", value, decodeSandboxList); }
}
export class CreateSandbox extends Unary<OperationAccepted> {
  constructor(value: MutationSubmission<CreateSandboxIntent>) { super(creationKind("sandbox.create", value), "operation.accepted", submission(value), decodeOperationAccepted); }
}

// Do not let a peer that understands only the legacy opcode silently ignore a required limit.
function creationKind(kind: string, value: MutationSubmission<CreateSandboxIntent | RestoreSnapshotIntent>): string {
  const intent = value.durable.mutation.intent;
  const limits = intent.create_options.jail_limits;
  if (limits === undefined || Object.keys(limits).length === 0) return kind;
  if (intent.isolation_profile !== "linux-jail-v1") throw new WireError("invalid_record");
  return kind + ".limited";
}
export class StartSandbox extends Unary<OperationAccepted> {
  constructor(value: Mutation<StartSandboxIntent>) { super("sandbox.start", "operation.accepted", mutation(value), decodeOperationAccepted); }
}
export class StopSandbox extends Unary<OperationAccepted> {
  constructor(value: Mutation<SandboxActionIntent>) { super("sandbox.stop", "operation.accepted", mutation(value), decodeOperationAccepted); }
}
export class DrainSandbox extends Unary<OperationAccepted> {
  constructor(value: Mutation<SandboxActionIntent>) { super("sandbox.drain", "operation.accepted", mutation(value), decodeOperationAccepted); }
}
export class KillSandbox extends Unary<OperationAccepted> {
  constructor(value: Mutation<SandboxActionIntent>) { super("sandbox.kill", "operation.accepted", mutation(value), decodeOperationAccepted); }
}
export class RestartSandbox extends Unary<OperationAccepted> {
  constructor(value: Mutation<RestartSandboxIntent>) { super("sandbox.restart", "operation.accepted", mutation(value), decodeOperationAccepted); }
}
export class RemoveSandbox extends Unary<OperationAccepted> {
  constructor(value: Mutation<SandboxActionIntent>) { super("sandbox.remove", "operation.accepted", mutation(value), decodeOperationAccepted); }
}
export class ModifySandbox extends Unary<OperationAccepted> {
  constructor(value: MutationSubmission<ModifySandboxIntent>) { super("sandbox.modify", "operation.accepted", submission(value), decodeOperationAccepted); }
}
export class PauseSandbox extends Unary<OperationAccepted> {
  constructor(value: Mutation<ResidentStateIntent>) { super("sandbox.pause", "operation.accepted", mutation(value), decodeOperationAccepted); }
}
export class ResumeSandbox extends Unary<OperationAccepted> {
  constructor(value: Mutation<ResidentStateIntent>) { super("sandbox.resume", "operation.accepted", mutation(value), decodeOperationAccepted); }
}
export class TouchSandbox extends Unary<OperationAccepted> {
  constructor(value: Mutation<TouchSandboxIntent>) { super("sandbox.touch", "operation.accepted", mutation(value), decodeOperationAccepted); }
}
export class ForkSandbox extends Unary<OperationAccepted> {
  constructor(value: Mutation<ForkSandboxIntent>) { super("sandbox.fork", "operation.accepted", mutation(value), decodeOperationAccepted); }
}
export class CompactSandbox extends Unary<OperationAccepted> {
  constructor(value: Mutation<CompactSandboxIntent>) { super("sandbox.compact", "operation.accepted", mutation(value), decodeOperationAccepted); }
}
export class CreateSnapshot extends Unary<OperationAccepted> {
  constructor(value: Mutation<CreateSnapshotIntent>) { super("snapshot.create", "operation.accepted", mutation(value), decodeOperationAccepted); }
}
export class CreateSnapshotArchive extends Unary<OperationAccepted> {
  constructor(value: Mutation<CreateSnapshotArchiveIntent>) { super("snapshot.create_archive", "operation.accepted", mutation(value), decodeOperationAccepted); }
}
export class RestoreSnapshot extends Unary<OperationAccepted> {
  constructor(value: MutationSubmission<RestoreSnapshotIntent>) { super(creationKind("snapshot.restore", value), "operation.accepted", submission(value), decodeOperationAccepted); }
}
export class GetOperation extends Unary<OperationRecord> {
  constructor(value: OperationSelector) { super("operation.get", "operation.get.result", value, decodeOperationRecord); }
}
export class CancelOperation extends Unary<OperationRecord> {
  constructor(value: Mutation<OperationSelector>) { super("operation.cancel", "operation.action.result", mutation(value), decodeOperationRecord); }
}
export class RetryOperation extends Unary<OperationRecord> {
  constructor(value: Mutation<OperationSelector>) { super("operation.retry", "operation.action.result", mutation(value), decodeOperationRecord); }
}
export class ProvideInputs extends Unary<OperationRecord> {
  constructor(value: ProvideOperationInputs) { super("operation.provide_inputs", "operation.action.result", value, decodeOperationRecord); }
}

export class WatchSupervisor {
  constructor(readonly value: WatchCatalog) {}
  message(): EncodedMessage { return encodedMessage("supervisor.watch", encodeRecord(this.value)); }
}
export class WatchOperation {
  constructor(readonly value: WatchOperationRequest) {}
  message(): EncodedMessage { return encodedMessage("operation.watch", encodeRecord(this.value)); }
}
export function decodeCatalogEvent(frame: InboundFrame): CatalogEvent { return checked(frame, "supervisor.event", decodeCatalogEventPayload, false); }
export function decodeOperationEvent(frame: InboundFrame): OperationRecord { return checked(frame, "operation.event", decodeOperationRecord, false); }
export function decodeCatalogWatchEnd(frame: InboundFrame): WatchEnd {
  return checked(frame, "supervisor.watch.end", decodeWatchEndPayload);
}
export function decodeOperationWatchEnd(frame: InboundFrame): WatchEnd {
  return checked(frame, "operation.watch.end", decodeWatchEndPayload);
}
