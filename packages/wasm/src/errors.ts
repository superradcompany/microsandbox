// Typed error hierarchy matching `microsandbox` (`sdk/node-ts/src/errors.ts`)
// — strictly zero `node:*` imports.

export type MicrosandboxErrorCode =
  | "agentClient"
  | "bootStart"
  | "execFailed"
  | "execTimeout"
  | "invalidConfig"
  | "io"
  | "networkBuilder"
  | "noDefaultCommand"
  | "patchFailed"
  | "protocol"
  | "resizeTimeout"
  | "resizeWait"
  | "runtime"
  | "sandboxAlreadyExists"
  | "sandboxFsOps"
  | "sandboxNotFound"
  | "sandboxNotRunning"
  | "sandboxStillRunning"
  | "snapshotAlreadyExists"
  | "snapshotNotFound"
  | "stopTimeout"
  | "unsupported"
  | "unsupportedOperation"
  | "volumeAlreadyExists"
  | "volumeNotFound"
  | "custom";

export class MicrosandboxError extends Error {
  readonly code: MicrosandboxErrorCode;

  constructor(code: MicrosandboxErrorCode, message: string, options?: ErrorOptions) {
    super(message, options);
    this.code = code;
    this.name = new.target.name;
  }
}

export class AgentClientError extends MicrosandboxError {
  constructor(message: string, options?: ErrorOptions) {
    super("agentClient", message, options);
  }
}

export class BootStartError extends MicrosandboxError {
  constructor(message: string, options?: ErrorOptions) {
    super("bootStart", message, options);
  }
}

export class ExecFailedError extends MicrosandboxError {
  constructor(message: string, options?: ErrorOptions) {
    super("execFailed", message, options);
  }
}

export class ExecTimeoutError extends MicrosandboxError {
  constructor(message: string, options?: ErrorOptions) {
    super("execTimeout", message, options);
  }
}

export class InvalidConfigError extends MicrosandboxError {
  constructor(message: string, options?: ErrorOptions) {
    super("invalidConfig", message, options);
  }
}

export class NetworkBuilderError extends MicrosandboxError {
  constructor(message: string, options?: ErrorOptions) {
    super("networkBuilder", message, options);
  }
}

export class NoDefaultCommandError extends MicrosandboxError {
  constructor(message = "sandbox has no default entrypoint or cmd", options?: ErrorOptions) {
    super("noDefaultCommand", message, options);
  }
}

export class PatchFailedError extends MicrosandboxError {
  constructor(message: string, options?: ErrorOptions) {
    super("patchFailed", message, options);
  }
}

export class SandboxAlreadyExistsError extends MicrosandboxError {
  constructor(name: string, options?: ErrorOptions, raw = false) {
    super("sandboxAlreadyExists", raw ? name : `sandbox "${name}" already exists`, options);
  }

  static raw(message: string, options?: ErrorOptions): SandboxAlreadyExistsError {
    return new SandboxAlreadyExistsError(message, options, true);
  }
}

export class SandboxNotFoundError extends MicrosandboxError {
  constructor(name: string, options?: ErrorOptions, raw = false) {
    super("sandboxNotFound", raw ? name : `sandbox "${name}" not found`, options);
  }

  static raw(message: string, options?: ErrorOptions): SandboxNotFoundError {
    return new SandboxNotFoundError(message, options, true);
  }
}

export class SandboxNotRunningError extends MicrosandboxError {
  constructor(name: string, options?: ErrorOptions, raw = false) {
    super("sandboxNotRunning", raw ? name : `sandbox "${name}" is not running`, options);
  }

  static raw(message: string, options?: ErrorOptions): SandboxNotRunningError {
    return new SandboxNotRunningError(message, options, true);
  }
}

export class SnapshotAlreadyExistsError extends MicrosandboxError {
  constructor(name: string, options?: ErrorOptions) {
    super("snapshotAlreadyExists", `snapshot "${name}" already exists`, options);
  }
}

export class SnapshotNotFoundError extends MicrosandboxError {
  constructor(name: string, options?: ErrorOptions) {
    super("snapshotNotFound", `snapshot "${name}" not found`, options);
  }
}

export class VolumeAlreadyExistsError extends MicrosandboxError {
  constructor(name: string, options?: ErrorOptions, raw = false) {
    super("volumeAlreadyExists", raw ? name : `volume "${name}" already exists`, options);
  }

  static raw(message: string, options?: ErrorOptions): VolumeAlreadyExistsError {
    return new VolumeAlreadyExistsError(message, options, true);
  }
}

export class VolumeNotFoundError extends MicrosandboxError {
  constructor(name: string, options?: ErrorOptions, raw = false) {
    super("volumeNotFound", raw ? name : `volume "${name}" not found`, options);
  }

  static raw(message: string, options?: ErrorOptions): VolumeNotFoundError {
    return new VolumeNotFoundError(message, options, true);
  }
}

export class UnsupportedError extends MicrosandboxError {
  constructor(message: string, options?: ErrorOptions) {
    super("unsupported", message, options);
  }
}

export class UnsupportedOperationError extends MicrosandboxError {
  constructor(message: string, options?: ErrorOptions) {
    super("unsupportedOperation", message, options);
  }
}

export class StopTimeoutError extends MicrosandboxError {
  constructor(message = "sandbox stop timed out", options?: ErrorOptions) {
    super("stopTimeout", message, options);
  }
}

export class ResizeTimeoutError extends MicrosandboxError {
  constructor(message = "sandbox resize timed out", options?: ErrorOptions) {
    super("resizeTimeout", message, options);
  }
}

export interface ResizeWaitFailure {
  readonly resource: string;
  readonly message: string;
}

export class ResizeWaitError extends MicrosandboxError {
  readonly failures: readonly ResizeWaitFailure[];

  constructor(
    message: string,
    failures: readonly ResizeWaitFailure[] = [],
    options?: ErrorOptions,
  ) {
    super("resizeWait", message, options);
    this.failures = failures;
  }
}

export class IoError extends MicrosandboxError {
  constructor(message: string, options?: ErrorOptions) {
    super("io", message, options);
  }
}

export class ProtocolError extends MicrosandboxError {
  constructor(message: string, options?: ErrorOptions) {
    super("protocol", message, options);
  }
}

export class RuntimeError extends MicrosandboxError {
  constructor(message: string, options?: ErrorOptions) {
    super("runtime", message, options);
  }
}

export class SandboxFsOpsError extends MicrosandboxError {
  constructor(message: string, options?: ErrorOptions) {
    super("sandboxFsOps", message, options);
  }
}

export class SandboxStillRunningError extends MicrosandboxError {
  constructor(name: string, options?: ErrorOptions, raw = false) {
    super("sandboxStillRunning", raw ? name : `sandbox "${name}" is still running`, options);
  }

  static raw(message: string, options?: ErrorOptions): SandboxStillRunningError {
    return new SandboxStillRunningError(message, options, true);
  }
}

export class CustomError extends MicrosandboxError {
  constructor(message: string, options?: ErrorOptions) {
    super("custom", message, options);
  }
}

export class JobError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly jobId?: string,
  ) {
    super(message);
    this.name = "JobError";
  }
}
