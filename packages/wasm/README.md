# Microsandbox Wasm SDK

The browser, WebView and Node entry points use one Wakrun machine per sandbox. Wakrun runs the VM, serves portable 9P shares, connects the host devices and controls suspend and resume. The SDK prepares the guest agent, resolves images, applies network policy and manages sandbox credentials. The CLI worker also records host mount identities and rebuilds the guest runtime directory when it restores a snapshot.

## Network policy and snapshots

A new network policy allows ingress and denies egress by default. Set both directions explicitly when your application requires a different policy.

Wasm captures full snapshots. `snapshotWith()` rejects `full: false`, `guestFlush` and `recordIntegrity` before capture. Public metadata omits network secret values and registry credentials. WebView responses use an empty string for secret values so mobile clients can decode the configuration. Restore uses the private configuration retained by the runtime.

For local CLI development, set `MSB_WASM_RUNNER` and `MSB_AGENTD_BIN` to the paths of the runner and guest binary. The CLI no longer searches the working directory for these files.

## Files open during suspend

With Wakrun 0.1.1, the Wasm SDK remounts 9P shares when the guest reconnects. Reopen shared files after resume. An existing file descriptor can return an I/O error. A process that maps a shared file can receive `SIGBUS` when it first accesses an uncached page, even if it closed the original descriptor.

If a program must keep running across suspend, put its executable and any mapped libraries on a guest disk or executable guest tmpfs before starting it. Reading a shared file into the page cache before suspend only helps until Linux evicts those pages.

## Update Wakrun

The SDK and CLI worker use the same version of `@superradcompany/wakrun` from npm. To upgrade, run these commands from the repository root. Replace `0.1.1` with the release you want to test.

```sh
npm --prefix packages/wasm install --save-exact @superradcompany/wakrun@0.1.1
npm --prefix examples/mobile-wasm/web install --package-lock-only --ignore-scripts
npm --prefix packages/wasm ls @superradcompany/wakrun unkernel
```

Check that the SDK and Wakrun resolve to a single copy of `unkernel`. Review both lockfiles and run the integration tests below.

## Test the integration

Build the shared clients, stage the ARM64 Linux guest agent, and run the tests from the repository root. Set `MSB_AGENTD_BIN` if the agent is outside `build/agentd`.

```sh
npm --prefix packages ci
npm --prefix packages run build
npm --prefix packages/wasm ci
npm --prefix packages/wasm run build:wasm
npm --prefix packages/wasm run prepare:assets
npm --prefix packages/wasm test
npm --prefix packages/wasm run test:browser
```

The browser test needs Chromium. Set `WAKRUN_BROWSER_CHANNEL=chrome` to use installed Chrome.
