// The native transport is shared. Network policy and secret operations belong
// to the sandbox session that requested them.
import type { NetDevice } from "unkernel";
import { NativeBridgeClient, createNativeFrameNetDevice } from "@superradcompany/wakrun";
import type { NativeNetworkBootstrap } from "./types.js";

export {
  NativeBridgeClient,
  createNativeBridgeNet,
  createNativeBridgeShare,
  createNativeBridgeSnapshotStore,
  createNativeFrameNetDevice,
  type NativeBridgeMessage,
  type NativeBridgeRequest,
  type NativeBridgeTransport,
} from "@superradcompany/wakrun";

/**
 * Active native `SmoltcpNetwork` L2 session bridged into the Wasm `kwnet` device.
 */
export interface NativeFrameNetworkSession {
  sessionId: number;
  bootstrap: NativeNetworkBootstrap;
  device: NetDevice;
  rotateSecret(name: string, value: string): Promise<void>;
  removeSecret(name: string): Promise<void>;
  setSecretAllowedHosts(name: string, hosts: readonly string[]): Promise<void>;
}

/**
 * Open an in-process Rust `SmoltcpNetwork` session on the enclosing native host.
 *
 * Returns `null` only when the native host does not implement `net.openSession`
 * (allowing callers to fall back to [`createNativeBridgeNet`]). Configuration or
 * validation errors returned by the native host are rethrown verbatim.
 */
export async function openNativeNetworkSession(
  bridge: NativeBridgeClient,
  networkConfig: unknown,
): Promise<NativeFrameNetworkSession | null> {
  let res: { sessionId: number; bootstrap: NativeNetworkBootstrap };
  try {
    res = await bridge.call<{ sessionId: number; bootstrap: NativeNetworkBootstrap }>(
      "net.openSession",
      { config: networkConfig },
    );
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    if (message.includes("unsupported net bridge method") || message.includes("unsupported host bridge method")) {
      return null;
    }
    throw err;
  }

  const macBytes =
    Array.isArray(res.bootstrap?.macBytes) && res.bootstrap.macBytes.length === 6
      ? res.bootstrap.macBytes
      : [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
  const device = createNativeFrameNetDevice(bridge, res.sessionId, macBytes);
  return {
    sessionId: res.sessionId,
    bootstrap: res.bootstrap,
    device,
    async rotateSecret(name: string, value: string): Promise<void> {
      await bridge.call("net.rotateSecret", { sessionId: res.sessionId, name, value });
    },
    async removeSecret(name: string): Promise<void> {
      await bridge.call("net.removeSecret", { sessionId: res.sessionId, name });
    },
    async setSecretAllowedHosts(name: string, hosts: readonly string[]): Promise<void> {
      await bridge.call("net.setSecretAllowedHosts", {
        sessionId: res.sessionId,
        name,
        hosts: [...hosts],
      });
    },
  };
}
