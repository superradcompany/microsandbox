import { describe, expect, it, vi } from "vitest";

const native = vi.hoisted(() => ({
  connectSandbox: vi.fn(async (_name: string, _opts?: unknown) => ({})),
  connect: vi.fn(async (_path: string, _opts?: unknown) => ({})),
}));
vi.mock("../../dist/internal/napi.js", () => ({ napi: { AgentClient: native } }));
import { AgentClient } from "../../dist/agent.js";

describe("agent connect timeout", () => {
  it.each([-1, NaN, Infinity, 0.5, 4294967296, null as unknown as number])(
    "rejects %s before dispatch",
    async (ms) => {
    native.connectSandbox.mockClear();
    native.connect.mockClear();

    for (const connect of [
      () => AgentClient.connectSandbox("fixture", { timeoutMs: ms }),
      () => AgentClient.connect("/tmp/agent.sock", { timeoutMs: ms }),
    ]) {
      const result = connect();
      await expect(result).rejects.toBeInstanceOf(RangeError);
      await expect(result).rejects.toThrow(
        "connect timeout must be an integer from 0 to 4294967295 milliseconds",
      );
    }

    expect(native.connectSandbox).not.toHaveBeenCalled();
    expect(native.connect).not.toHaveBeenCalled();
  });

  it.each([0, 4294967295])("forwards %s unchanged", async (ms) => {
    native.connectSandbox.mockClear();
    native.connect.mockClear();

    await AgentClient.connectSandbox("fixture", { timeoutMs: ms });
    await AgentClient.connect("/tmp/agent.sock", { timeoutMs: ms });

    expect(native.connectSandbox).toHaveBeenCalledExactlyOnceWith("fixture", { timeoutMs: ms });
    expect(native.connect).toHaveBeenCalledExactlyOnceWith("/tmp/agent.sock", { timeoutMs: ms });
  });

  it("forwards absent options unchanged", async () => {
    native.connectSandbox.mockClear();
    native.connect.mockClear();

    await AgentClient.connectSandbox("fixture");
    await AgentClient.connect("/tmp/agent.sock");

    expect(native.connectSandbox).toHaveBeenCalledExactlyOnceWith("fixture", undefined);
    expect(native.connect).toHaveBeenCalledExactlyOnceWith("/tmp/agent.sock", undefined);
  });
});
