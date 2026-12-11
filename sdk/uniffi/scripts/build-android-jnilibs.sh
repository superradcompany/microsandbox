#!/usr/bin/env bash
# Build `sdk/uniffi` (`--profile release-small`) for Android ABIs via `cargo-ndk`
# and stage stripped `libmicrosandbox_uniffi.so` libraries into:
#   - `sdk/kotlin/android/src/main/jniLibs/<abi>/libmicrosandbox_uniffi.so`
#   - `sdk/dart/android/src/main/jniLibs/<abi>/libmicrosandbox_uniffi.so` (if `--with-dart`)
#
# Prerequisites:
#   - Android NDK (`ANDROID_NDK_HOME` or `NDK_HOME`)
#   - `cargo install cargo-ndk`
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
cd "$REPO_ROOT"

if ! command -v cargo-ndk >/dev/null 2>&1; then
  echo "error: cargo-ndk is required (install via 'cargo install cargo-ndk')" >&2
  exit 1
fi

WITH_DART=0
if [[ "${1:-}" == "--with-dart" ]]; then
  WITH_DART=1
fi

ABIS=("arm64-v8a" "x86_64")
RUST_TARGETS=("aarch64-linux-android" "x86_64-linux-android")
for target in "${RUST_TARGETS[@]}"; do
  rustup target add "$target" >/dev/null
done

KOTLIN_JNILIBS="sdk/kotlin/android/src/main/jniLibs"
mkdir -p "$KOTLIN_JNILIBS"

NDK_ARGS=()
for abi in "${ABIS[@]}"; do
  NDK_ARGS+=(-t "$abi")
done

echo "==> Building microsandbox-uniffi for Android ABIs: ${ABIS[*]}"
cargo ndk "${NDK_ARGS[@]}" --platform 26 -o "$KOTLIN_JNILIBS" \
  build -p microsandbox-uniffi --profile release-small

# Regenerate Kotlin UniFFI bindings to guarantee checksum parity.
"$SCRIPT_DIR/generate-bindings.sh"

if [[ "$WITH_DART" -eq 1 ]]; then
  DART_JNILIBS="sdk/dart/android/src/main/jniLibs"
  mkdir -p "$DART_JNILIBS"
  cp -R "$KOTLIN_JNILIBS"/. "$DART_JNILIBS"/
  echo "Copied Android jniLibs into $DART_JNILIBS"
fi

find "$KOTLIN_JNILIBS" -name 'libmicrosandbox_uniffi.so' -exec ls -lh {} +
