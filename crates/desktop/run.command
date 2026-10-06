#!/bin/zsh
set -e
desktop_dir="$(cd -- "$(dirname -- "$0")" && pwd)"
cd "$desktop_dir"
cargo run -p microsandbox-desktop --release --locked
