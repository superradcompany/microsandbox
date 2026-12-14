#!/usr/bin/env bash
# Build `sdk/uniffi` (`--profile release-small`) and regenerate Swift + Kotlin
# UniFFI bindings into `sdk/swift` and `sdk/kotlin`.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
cd "$REPO_ROOT"

# Avoid macOS ld64/strip LINKEDIT misalignment when dlopen'd by dart:ffi / JNA.
if [[ "$(uname -s)" == "Darwin" ]]; then
  export CARGO_PROFILE_RELEASE_SMALL_STRIP=none
fi

cargo build -p microsandbox-uniffi --profile release-small --features local,cloud

TARGET_DIR="$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
DYLIB="$TARGET_DIR/release-small/libmicrosandbox_uniffi.dylib"
if [[ ! -f "$DYLIB" ]]; then
  DYLIB="$TARGET_DIR/release-small/libmicrosandbox_uniffi.so"
fi

# Mirror desktop dylib/staticlib into local repo target/release-small when cargo
# uses an external CARGO_TARGET_DIR so SwiftPM, Gradle, and Dart tests find them.
if [[ "$TARGET_DIR" != "$REPO_ROOT/target" ]]; then
  mkdir -p "$REPO_ROOT/target/release-small"
  cp -f "$DYLIB" "$REPO_ROOT/target/release-small/"
  if [[ -f "$TARGET_DIR/release-small/libmicrosandbox_uniffi.a" ]]; then
    cp -f "$TARGET_DIR/release-small/libmicrosandbox_uniffi.a" "$REPO_ROOT/target/release-small/"
  fi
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

python3 - <<'PY'
from pathlib import Path
for rel in (
    "sdk/swift/Sources/microsandbox_uniffiFFI/include/microsandbox_uniffiFFI.h",
    "sdk/swift/Sources/microsandbox_uniffiFFI/include/module.modulemap",
    "sdk/swift/Sources/MicrosandboxUniFFI/microsandbox_uniffi.swift",
    "sdk/kotlin/core/src/main/kotlin/uniffi/microsandbox_uniffi/microsandbox_uniffi.kt",
):
    p = Path(rel)
    lines = [line.rstrip(" \t") for line in p.read_text(encoding="utf-8").splitlines()]
    while lines and lines[-1] == "":
        lines.pop()
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
PY

echo "Regenerated Swift and Kotlin UniFFI bindings from $DYLIB"
