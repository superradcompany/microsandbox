#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$project_dir"

profile="${MSB_DESKTOP_PROFILE:-release}"

cargo fmt -p microsandbox-desktop -- --check
cargo clippy -p microsandbox-desktop --profile "$profile" --locked --all-targets -- -D warnings
cargo test -p microsandbox-desktop --profile "$profile" --locked
cargo build -p microsandbox-desktop --profile "$profile" --locked
