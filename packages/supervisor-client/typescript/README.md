# @microsandbox/supervisor-client

When connecting on behalf of a configured local context, pass its independently derived `expectedHostPolicy` in the client configuration, including on reconnect. The client checks the welcome before exposing a request handle. A mismatch returns `SupervisorPolicyMismatch` with `not_sent`; it never falls back to another supervisor or direct mode.

Typed TypeScript client for the local microsandbox supervisor protocol.

The browser-safe root accepts caller-owned transports and connectors. Node endpoint dialing lives in `@microsandbox/supervisor-client/node`. The package performs only the configured `MSBS` and CBOR handshake; it does not start a supervisor process.

```ts
import { connectSupervisor } from "@microsandbox/supervisor-client/node";
import { GetSupervisorStatus } from "@microsandbox/supervisor-client";

const client = await connectSupervisor("/run/user/1000/microsandbox/supervisor.sock", {
  implementationVersion: "0.7.6",
  clientInstanceId: crypto.getRandomValues(new Uint8Array(16)),
  canonicalHomeDigest: new Uint8Array(32),
});
const status = await client.requestTyped(new GetSupervisorStatus());
```
