import { Client, ClientError, defaultLimits, type ByteTransport, type ConnectOptions, type Connector, type InboundFrame, type OutboundMessage, type RequestOptions } from "@microsandbox/protocol-client";
import { closeTransport, ControlAttempt, controlError } from "./attempt.js";
import type { ControlClient } from "./client.js";
import type { ControlDialer, VerifiedControlConnector } from "./dialer.js";
import { ControlClientError } from "./error.js";
import { JsonSession } from "./json-session.js";
import type { ControlMode, JsonReply } from "./json-reply.js";
import { nativeJsonRequest, requestMinGeneration, type AnyControlRequest } from "./legacy-request.js";
import {
  DEFAULT_REQUEST_TIMEOUT_MS, DEFAULT_SETUP_TIMEOUT_MS,
  type Capabilities, type RuntimeCapabilities,
} from "./records.js";
import { ControlProtocol } from "./protocol.js";
import { GetRuntimeCapabilities } from "./request.js";

export type ControlReply = { kind: "cbor"; frame: InboundFrame } | { kind: "json"; reply: JsonReply };
type Session = {
  dialer: ControlDialer; options: ConnectOptions; json: JsonSession; framed?: ControlClient;
  closed: AbortController; capabilities: Readonly<Capabilities>;
  runtimeCapabilities: Readonly<RuntimeCapabilities>;
};

/** Shared automatic discovery; JSON and CBOR keep their actual reply formats. */
export class ControlConnection {
  private constructor(private readonly session: Session) {}
  static connectConnector(connector: Connector, options: ConnectOptions = {}): Promise<ControlConnection> {
    return this.establish({ connector }, options);
  }
  static connectVerifiedConnector(connector: VerifiedControlConnector, options: ConnectOptions = {}): Promise<ControlConnection> {
    return this.establish({ connector, verifier: connector }, options);
  }
  private static async establish(dialer: ControlDialer, options: ConnectOptions): Promise<ControlConnection> {
    const json = new JsonSession(dialer, options, "json");
    const attempt = new ControlAttempt(options.setupTimeoutMs ?? DEFAULT_SETUP_TIMEOUT_MS, [options.signal]);
    let framed: ControlClient | undefined;
    let transport: ByteTransport | undefined;
    try {
      const discovery = await json.discover(attempt);
      const mode = discovery.mode;
      let capabilities = discovery.capabilities;
      if (mode === "cbor") {
        // Discovery finishes and closes its JSON stream. Positive advertisement
        // requires a fresh framed handshake; failures must never downgrade.
        transport = await attempt.connect(dialer.connector);
        if (dialer.verifier) await attempt.run(() => dialer.verifier!.verifySession(attempt.context));
        const protocol = new ControlProtocol(), owned = transport;
        const established = await attempt.run(() => protocol.establish(owned, { ...attempt.context, limits: defaultLimits(json.options.limits) }));
        attempt.check();
        framed = await Client.fromEstablished(protocol, established);
        transport = undefined; // The generic reader/writer now own the stream.
        // New framed-only facilities must be observed on the negotiated peer. Keep older
        // generations' discovery exchange unchanged and retain the original setup deadline.
        if (framed.ready.welcome.generation >= 4) {
          const client = framed;
          capabilities = await attempt.run(() => client.requestTyped(new GetRuntimeCapabilities(), {
            signal: attempt.signal, requestTimeoutMs: attempt.remaining(),
          }));
        }
      }
      attempt.check();
      const generationOne = {
        root_disk_grow: capabilities.root_disk_grow, cpu_resize: capabilities.cpu_resize,
        memory_resize: capabilities.memory_resize, secrets_update: capabilities.secrets_update,
      };
      return new ControlConnection({
        dialer, options: json.options, json, framed, closed: new AbortController(),
        capabilities: Object.freeze(generationOne), runtimeCapabilities: Object.freeze(capabilities),
      });
    } catch (error) {
      if (transport) await closeTransport(transport);
      await framed?.close(); await json.close();
      const failure = controlError(error);
      throw failure instanceof ClientError ? failure.withDelivery("not_sent") : failure;
    } finally { attempt.dispose(); }
  }
  clone(): ControlConnection { return new ControlConnection(this.session); }
  get mode(): ControlMode { return this.session.framed ? "cbor" : "json"; }
  /** Validated discovery snapshot; GetCapabilities explicitly requests a fresh observation. */
  get capabilities(): Readonly<Capabilities> { return this.session.capabilities; }
  /** Complete generation-two capability inventory obtained during discovery. */
  get runtimeCapabilities(): Readonly<RuntimeCapabilities> { return this.session.runtimeCapabilities; }
  isClosed(): boolean { return this.session.json.isClosed() || (this.session.framed?.isClosed() ?? false); }
  framed(): ControlClient {
    if (!this.session.framed) throw new ControlClientError("unsupported_mode");
    return this.session.framed;
  }
  async close(): Promise<void> {
    this.session.closed.abort(new ClientError("closed"));
    await Promise.all([this.session.json.close(), this.session.framed?.close()]);
  }
  async request(message: OutboundMessage, options: RequestOptions = {}): Promise<ControlReply> {
    if (!this.session.framed) return { kind: "json", reply: await this.session.json.operation(nativeJsonRequest(message), options) };
    return { kind: "cbor", frame: await this.framedOperation(options, framedOptions => this.session.framed!.request(message, framedOptions)) };
  }
  async requestTyped<T>(request: AnyControlRequest<T>, options: RequestOptions = {}): Promise<T> {
    if (!this.session.framed) return request.decodeJson(await this.session.json.operation(request.jsonRequest(), options));
    if (requestMinGeneration(request) > this.session.framed.ready.welcome.generation) {
      const json = new JsonSession(this.session.dialer, this.session.options, "cbor");
      return request.decodeJson(await json.operation(request.jsonRequest(), options));
    }
    const configurationBlockCapacity = "requiresConfigurationBlockCapacity" in request && request.requiresConfigurationBlockCapacity === true;
    const configurationExecLimits = "requiresConfigurationExecLimits" in request && request.requiresConfigurationExecLimits === true;
    const configurationFreezeResources = "requiresConfigurationFreezeResources" in request && request.requiresConfigurationFreezeResources === true;
    const configurationStorage = "requiresConfigurationStorage" in request && request.requiresConfigurationStorage === true;
    const configurationCapture = configurationBlockCapacity || configurationExecLimits || configurationFreezeResources || configurationStorage || "requiresConfigurationCapture" in request && request.requiresConfigurationCapture === true;
    return this.framedOperation(options, async (framedOptions, attempt) => {
      if (!configurationCapture) return this.session.framed!.requestTyped(request, framedOptions);
      // Use the actual framed connection, not discovery from a potentially replaced socket.
      // Both the read-only probe and the one mutation share the original operation deadline.
      let capabilities: RuntimeCapabilities;
      try {
        capabilities = await this.session.framed!.requestTyped(new GetRuntimeCapabilities(), framedOptions);
        attempt.check();
      } catch (error) {
        // A failed probe leaves the mutation unsent, even if the probe was admitted.
        attempt.check();
        const failure = controlError(error);
        throw failure instanceof ClientError ? failure.withDelivery("not_sent") : new ClientError("invalid_data");
      }
      if (!capabilities.configuration_capture || (configurationStorage && !capabilities.configuration_storage) || (configurationBlockCapacity && !capabilities.configuration_block_capacity) || (configurationExecLimits && !capabilities.configuration_exec_limits) || (configurationFreezeResources && !capabilities.configuration_freeze_resources)) throw new ClientError("unsupported_operation");
      return this.session.framed!.requestTyped(request, framedOptions);
    });
  }
  private async framedOperation<T>(options: RequestOptions, operation: (options: RequestOptions, attempt: ControlAttempt) => Promise<T>): Promise<T> {
    if (this.isClosed()) throw new ClientError("closed");
    const timeoutMs = options.requestTimeoutMs ?? this.session.options.limits?.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
    const attempt = new ControlAttempt(timeoutMs, [options.signal, this.session.closed.signal]);
    try {
      try {
        const verifier = this.session.dialer.verifier;
        if (verifier) await attempt.run(() => verifier.verifySession(attempt.context));
        attempt.check();
        if (this.isClosed()) throw new ClientError("closed");
      } catch (error) {
        await this.close();
        const failure = controlError(error);
        throw failure instanceof ClientError ? failure.withDelivery("not_sent") : failure;
      }
      // The signal owns the original deadline. Give each framed call the full
      // budget so its own timer cannot expire before that signal.
      return await operation({ ...options, signal: attempt.signal, requestTimeoutMs: timeoutMs }, attempt);
    } catch (error) {
      const reason = attempt.signal.reason;
      if (error instanceof ClientError && error.code === "cancelled" && reason instanceof ClientError && reason.code === "timeout") {
        throw reason.withDelivery(error.delivery);
      }
      throw error;
    } finally { attempt.dispose(); }
  }
}
