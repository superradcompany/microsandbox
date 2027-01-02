#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 <musl-target>" >&2
  exit 1
fi

musl_target="$1"
temp_dir="${RUNNER_TEMP:-$(mktemp -d)}"

rustup target add "$musl_target"
RUSTFLAGS="-C target-feature=+crt-static" \
  cargo build --profile ci --target "$musl_target" \
    -p microsandbox-jailer --bin msb-jailer
cp "target/${musl_target}/ci/msb-jailer" build/msb-jailer

RUSTFLAGS="-C link-arg=-Wl,-rpath,\$ORIGIN" \
  cargo build --profile ci --target-dir target/jail-runtime \
    --no-default-features --features embed-binaries,net,ssh,keyring,jail-runtime \
    -p microsandbox-cli --bin msb-jail-runtime
cp target/jail-runtime/ci/msb-jail-runtime build/msb-jail-runtime

chmod 755 build/msb-jailer build/msb-jail-runtime
build/msb-jailer --bundle-identity > "$temp_dir/jailer-identity.cbor"
build/msb-jail-runtime machine --jail-runtime-identity > "$temp_dir/runtime-identity.cbor"
test -s "$temp_dir/jailer-identity.cbor"
cmp "$temp_dir/jailer-identity.cbor" "$temp_dir/runtime-identity.cbor"
