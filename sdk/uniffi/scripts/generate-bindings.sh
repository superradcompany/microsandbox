#!/usr/bin/env bash
# Build `sdk/uniffi` (`--profile release-small`) and regenerate Swift + Kotlin
# UniFFI bindings into `sdk/swift` and `sdk/kotlin`.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
cd "$REPO_ROOT"

cargo build -p microsandbox-uniffi --profile release-small

TARGET_DIR="$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
DYLIB="$TARGET_DIR/release-small/libmicrosandbox_uniffi.dylib"
if [[ ! -f "$DYLIB" ]]; then
  DYLIB="$TARGET_DIR/release-small/libmicrosandbox_uniffi.so"
fi

TMP_SWIFT="$(mktemp -d)"
TMP_KOTLIN="$(mktemp -d)"
trap 'rm -rf "$TMP_SWIFT" "$TMP_KOTLIN"' EXIT

cargo run -p microsandbox-uniffi --features bindgen-cli --bin uniffi-bindgen -- \
  generate --library "$DYLIB" --language swift --out-dir "$TMP_SWIFT"
cargo run -p microsandbox-uniffi --features bindgen-cli --bin uniffi-bindgen -- \
  generate --library "$DYLIB" --language kotlin --no-format --out-dir "$TMP_KOTLIN"

mkdir -p sdk/swift/Sources/microsandbox_uniffiFFI/include sdk/swift/Sources/MicrosandboxUniFFI
cp "$TMP_SWIFT/microsandbox_uniffiFFI.h" sdk/swift/Sources/microsandbox_uniffiFFI/include/
cp "$TMP_SWIFT/microsandbox_uniffiFFI.modulemap" sdk/swift/Sources/microsandbox_uniffiFFI/include/module.modulemap
cp "$TMP_SWIFT/microsandbox_uniffi.swift" sdk/swift/Sources/MicrosandboxUniFFI/

mkdir -p sdk/kotlin/core/src/main/kotlin/uniffi/microsandbox_uniffi
cp "$TMP_KOTLIN/uniffi/microsandbox_uniffi/microsandbox_uniffi.kt" \
   sdk/kotlin/core/src/main/kotlin/uniffi/microsandbox_uniffi/microsandbox_uniffi.kt

echo "Regenerated Swift and Kotlin UniFFI bindings from $DYLIB"
