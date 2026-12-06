"""Build the local runtime, SDK bindings and modify adapters on macOS ARM64."""

import argparse
import json
import os
import platform
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[4]
HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out", required=True, help="New directory for build state and adapters"
    )
    parser.add_argument("--firmware", required=True, help="Matching libkrunfw.5.dylib")
    args = parser.parse_args()
    if (platform.system(), platform.machine()) != ("Darwin", "arm64"):
        parser.error("this build helper currently supports macOS ARM64")
    firmware = Path(args.firmware).resolve(strict=True)
    for tool in (
        "cargo",
        "just",
        "docker",
        "node",
        "npm",
        "go",
        "uv",
        "codesign",
        "openssl",
    ):
        if shutil.which(tool) is None:
            parser.error(f"missing prerequisite: {tool}")
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=False)
    project = out / "rust"
    project.mkdir()

    # JSON strings are also valid TOML basic strings for these filesystem paths.
    def quote(path):
        return json.dumps(str(path))

    (project / "Cargo.toml").write_text(f"""[package]
name = "msb-modify-qualification"
version = "0.0.0"
edition = "2024"
[dependencies]
microsandbox = {{ path = {quote(ROOT / "sdk/rust")} }}
microsandbox-types = {{ path = {quote(ROOT / "packages/microsandbox-types/rust")} }}
serde_json = "1"
tokio = {{ version = "1", features = ["full"] }}
[[bin]]
name = "msb-modify-qualification"
path = {quote(HERE / "rust.rs")}
[workspace]
""")
    shutil.copyfile(ROOT / "Cargo.lock", project / "Cargo.lock")
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("MSB_", "MICROSANDBOX_"))
    }
    env.update(
        CARGO_TARGET_DIR=str(ROOT / "target"),
        MSB_HOME=str(out / "build-home"),
        UV_PROJECT_ENVIRONMENT=str(ROOT / "sdk/python/.venv"),
    )

    def run(*command, cwd=ROOT):
        print("+", " ".join(map(str, command)), flush=True)
        subprocess.run(list(map(str, command)), cwd=cwd, env=env, check=True)

    # Bootstrap the CLI without the SDK's runtime-download feature: the host
    # binary does not exist yet, so requiring a complete artifact pair cycles.
    run("just", "build-agentd")
    build = ROOT / "build"
    destination = build / "libkrunfw.5.dylib"
    if destination.resolve() != firmware:
        if destination.is_symlink():
            destination.unlink()
        shutil.copyfile(firmware, destination)
    run(
        "cargo",
        "build",
        "-p",
        "microsandbox-cli",
        "--no-default-features",
        "--features",
        "embed-binaries,net,ssh",
    )
    shutil.copy2(ROOT / "target/debug/msb", build / "msb")
    run(
        "codesign",
        "--entitlements",
        ROOT / "msb-entitlements.plist",
        "--force",
        "-s",
        "-",
        build / "msb",
    )

    # Bindings can now acquire the complete local pair, never a released msb.
    env["MSB_EMBED_ARTIFACTS_DIR"] = str(build)
    run("cargo", "build", "-p", "microsandbox-node", "-p", "microsandbox-go")
    shutil.copyfile(
        ROOT / "target/debug/libmicrosandbox_node.dylib",
        ROOT / "sdk/node-ts/native/microsandbox.darwin-arm64.node",
    )
    # Install the locked JS tools alongside the locally built native binding.
    # Release-platform optional packages may be absent from a development lockfile.
    run("npm", "install", "--no-save", "--ignore-scripts", "--omit=optional", cwd=ROOT / "sdk/node-ts")
    run("npm", "run", "build:ts", cwd=ROOT / "sdk/node-ts")
    run("uv", "sync", "--group", "dev", "--no-install-project", cwd=ROOT / "sdk/python")
    run("uv", "run", "--no-sync", "maturin", "develop", cwd=ROOT / "sdk/python")
    run("cargo", "build", "--manifest-path", project / "Cargo.toml")
    run(
        "go",
        "build",
        "-tags",
        "microsandbox_ffi_path",
        "-o",
        out / "go-adapter",
        HERE / "go.go",
        cwd=ROOT / "sdk/go",
    )
    print(
        json.dumps(
            {
                "rust_adapter": str(ROOT / "target/debug/msb-modify-qualification"),
                "go_adapter": str(out / "go-adapter"),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
