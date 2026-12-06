# Modify qualification

This suite calls the public Rust, TypeScript, Python and Go APIs against real
local VMs. Each SDK receives the same scenarios. The CLI independently reads
saved and active configuration; guest processes and loopback servers check
resource changes, disk growth, policy enforcement, ports, TLS, DNS, proxies and
secret substitution. Explicit clears, omitted values, rejected changes,
restart, next-start and stopped sandboxes are covered too.

The suite uses a **new** `--out` directory as `MSB_HOME`, strips inherited runtime
settings, and refuses system-managed configuration. It removes only the sandboxes
it created. Logs and the database remain in that directory for inspection. Use a
short path under `/private/tmp` on macOS because Unix socket paths are bounded.
All secret values and certificates are synthetic.

## Build

The build helper supports **macOS ARM64**. Start with a checkout of this change
and these prerequisites:

- Rust/Cargo (the repository's toolchain), Xcode command-line tools, and `just`.
- Docker running with Linux containers, for the guest agent build.
- Node.js 22 or later with npm, Go matching `sdk/go/go.mod`, Python 3.10 or later,
  and `uv`.
- OpenSSL with `req -addext` support (for the synthetic TLS certificates).
- A `libkrunfw.5.dylib` built from the revision pinned by this checkout, or the matching release artifact. Pass its path explicitly; the helper copies it into
  `build/` without modifying the source library.
- Network access for dependencies, the Docker build image and the Python Alpine
  guest image; hardware virtualization enabled.

For this checkout, v0.7.10 ships the pinned firmware. A newer firmware can stop at
guest init before the agent begins serving requests. From the repository root:

```sh
firmware_dir=$(mktemp -d)
gh release download v0.7.10 --repo superradcompany/microsandbox \
  --pattern libkrunfw-darwin-aarch64.dylib --dir "$firmware_dir"

python3 scripts/smoke/sdk/modify/build.py \
  --out /private/tmp/msb-modify-build \
  --firmware "$firmware_dir/libkrunfw-darwin-aarch64.dylib"
```

Use a new output directory for each build. No pre-existing `build/`, `target/`,
`node_modules`, Python environment or SDK distribution is needed. The helper
builds the guest agent, bootstraps and signs the CLI, then builds the native
bindings and TypeScript distribution, installs the Python development environment,
and builds the Rust/Go adapters. It strips inherited Microsandbox overrides and
uses its own build-time `MSB_HOME`. Cargo, npm, uv and Docker may use their normal
dependency caches. Build artifacts remain ignored inside the checkout.

The helper prints the two adapter paths. The Rust adapter exercises the
fluent modify and network builders; Python constructs the public enums and
request dataclasses; Go uses the public options and proxy factories; TypeScript
calls the public `modify` method.

## Run

Use the adapters and firmware prepared by the build helper:

```sh
python3 scripts/smoke/sdk/modify/run.py \
  --out /private/tmp/msb-modify-e2e \
  --rust-adapter target/debug/msb-modify-qualification \
  --go-adapter /private/tmp/msb-modify-build/go-adapter \
  --firmware build/libkrunfw.5.dylib
```

Use `--languages rust node python go` to select SDKs. The runner requires the
Python Alpine image, virtualization support, OpenSSL, and the native libraries.
It does not qualify remote cloud backends, Windows named pipes, or every possible
combination of settings. Assertions on saved settings verify SDK conversion;
traffic and guest assertions verify the corresponding runtime effects.

Also run `scripts/smoke/cli/live-network-policy.py` and
`scripts/smoke/cli/network-settings.py` for CLI/control-specific coverage such as
retained TCP connections, lifecycle restrictions, and file/flag precedence.

## Coverage ownership

The SDK suite repeats scenarios across languages to exercise each binding, not
to rerun the same internal API. Default-action edits share the port traffic
scenario instead of a separate persistence-only scenario.

The CLI suites cover different contracts: `live-network-policy.py` owns framed
protocol rejection, lifecycle gates and TCP policy revocation;
`network-settings.py` owns CLI flag/file precedence and host-port preflight;
`live-ports.py` owns live TCP/UDP retargeting, retained TCP streams, and atomic bind failure;
`root-disk-growth.py` owns disk layouts, compaction, snapshots and restore.

Run the networking suites from the repository root after building:

```sh
uv run scripts/smoke/cli/live-network-policy.py \
  --msb build/msb --firmware build/libkrunfw.5.dylib \
  --out /private/tmp/msb-policy-smoke
uv run scripts/smoke/cli/live-ports.py \
  --msb build/msb --firmware build/libkrunfw.5.dylib \
  --out /private/tmp/msb-ports-smoke
python3 scripts/smoke/cli/network-settings.py \
  --msb build/msb --firmware build/libkrunfw.5.dylib \
  --out /private/tmp/msb-settings-smoke
```

Each `--out` must be a new directory. Commit sources and this README, not the
output directories, binaries, logs or databases.
