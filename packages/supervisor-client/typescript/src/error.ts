import { ClientError, type Delivery, type InboundFrame } from "@microsandbox/protocol-client";
import type { SupervisorError } from "./records.js";

export type SupervisorClientErrorCode = "peer" | "invalid_response";

/** Setup refused locally; the setting is a caller-owned key, never a value from the peer. */
export class SupervisorPolicyMismatch extends ClientError {
  constructor(readonly setting: string, delivery: Delivery = "not_sent") {
    super("invalid_options", delivery);
    this.message += ": home supervisor configuration differs at " + setting;
  }
  override withDelivery(delivery: Delivery): SupervisorPolicyMismatch {
    return new SupervisorPolicyMismatch(this.setting, delivery);
  }
}

/** Checked-operation failure retaining the exact peer response. */
export class SupervisorClientError extends Error {
  constructor(
    readonly code: SupervisorClientErrorCode,
    readonly response: InboundFrame,
    readonly peerError?: SupervisorError,
  ) {
    super(code === "peer" ? "supervisor operation rejected by peer" : "invalid supervisor operation response");
    this.name = "SupervisorClientError";
  }
  readonly delivery = "unknown" as const;
  [Symbol.for("nodejs.util.inspect.custom")](): string { return "SupervisorClientError: " + this.message; }
}
