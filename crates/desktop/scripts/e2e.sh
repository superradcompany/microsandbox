#!/usr/bin/env bash
set -euo pipefail
project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$project_dir"
: "${MSB_DESKTOP_RUNTIME_DIR:?Set MSB_DESKTOP_RUNTIME_DIR to a matching runtime directory with bin/ and lib/}"
# Keep logs and the isolated catalog available after failure. The test cleans up its own VMs.
export MSB_DESKTOP_HOME
MSB_DESKTOP_HOME="$(mktemp -d "/tmp/msb-desktop-e2e-XXXXXX")"
echo "E2E data: $MSB_DESKTOP_HOME"
cargo test -p microsandbox-desktop --profile "${MSB_DESKTOP_PROFILE:-ci}" --locked --lib real_desktop_workflows -- --ignored --nocapture
