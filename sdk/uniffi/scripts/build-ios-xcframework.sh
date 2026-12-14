#!/usr/bin/env bash
# Build `sdk/uniffi` (`--profile release-small`) for Apple platforms and package
# `sdk/swift/MicrosandboxFFI.xcframework` (iOS device, iOS Simulator, macOS).
#
# Usage:
#   ./sdk/uniffi/scripts/build-ios-xcframework.sh
#   ./sdk/uniffi/scripts/build-ios-xcframework.sh --ios-only
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
cd "$REPO_ROOT"

IOS_ONLY=0
if [[ "${1:-}" == "--ios-only" ]]; then
  IOS_ONLY=1
fi

TARGETS=("aarch64-apple-ios" "aarch64-apple-ios-sim" "x86_64-apple-ios")
if [[ "$IOS_ONLY" -eq 0 ]]; then
  TARGETS+=("aarch64-apple-darwin")
fi

for target in "${TARGETS[@]}"; do
  rustup target add "$target" >/dev/null
  if [[ "$target" == *"-apple-darwin" ]]; then
    # macOS slice ships desktop local VM (`msb` + `libkrun`/`unkernel`) + Cloud.
    echo "==> Building microsandbox-uniffi ($target, release-small, features=local,cloud)"
    cargo build -p microsandbox-uniffi --target "$target" --profile release-small --features local,cloud
  else
    # iOS device & simulator slices include `net` (SmoltcpNetwork) and omit desktop `local` (`libkrun`/`msb` = 0 bytes).
    echo "==> Building microsandbox-uniffi ($target, release-small, features=net)"
    cargo build -p microsandbox-uniffi --target "$target" --profile release-small --no-default-features --features net
  fi
done

TARGET_DIR="$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"

# Regenerate UniFFI Swift sources, header, and modulemap.
"$SCRIPT_DIR/generate-bindings.sh"

HEADERS_DIR="sdk/swift/Sources/microsandbox_uniffiFFI/include"
OUT_XCFRAMEWORK="sdk/swift/MicrosandboxFFI.xcframework"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# Combine arm64 + x86_64 iOS Simulator static libraries into one universal slice.
SIM_LIB="$TMP_DIR/libmicrosandbox_uniffi_sim.a"
lipo -create \
  "$TARGET_DIR/aarch64-apple-ios-sim/release-small/libmicrosandbox_uniffi.a" \
  "$TARGET_DIR/x86_64-apple-ios/release-small/libmicrosandbox_uniffi.a" \
  -output "$SIM_LIB"

rm -rf "$OUT_XCFRAMEWORK"
XC_ARGS=(
  -create-xcframework
  -library "$TARGET_DIR/aarch64-apple-ios/release-small/libmicrosandbox_uniffi.a"
  -headers "$HEADERS_DIR"
  -library "$SIM_LIB"
  -headers "$HEADERS_DIR"
)
if [[ "$IOS_ONLY" -eq 0 ]]; then
  XC_ARGS+=(
    -library "$TARGET_DIR/aarch64-apple-darwin/release-small/libmicrosandbox_uniffi.a"
    -headers "$HEADERS_DIR"
  )
fi
XC_ARGS+=(-output "$OUT_XCFRAMEWORK")

xcodebuild "${XC_ARGS[@]}"
echo "Created $OUT_XCFRAMEWORK"
