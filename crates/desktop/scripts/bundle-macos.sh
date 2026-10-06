#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$project_dir"

profile="${MSB_DESKTOP_PROFILE:-release}"

if [[ "$(uname -s)" != Darwin ]]; then
    echo 'The .app bundle is only supported on macOS. Use cargo run -p microsandbox-desktop on other platforms.' >&2
    exit 1
fi

# Cargo reports the actual executable, including target overrides and shared caches.
build_report="$(mktemp)"
trap 'rm -f "$build_report"' EXIT
cargo build -p microsandbox-desktop --profile "$profile" --locked --message-format=json > "$build_report"
executable="$(python3 - "$build_report" <<'PYTHON'
import json
import sys

with open(sys.argv[1]) as report:
    for line in report:
        item = json.loads(line)
        if (item.get("reason") == "compiler-artifact"
                and item.get("target", {}).get("name") == "microsandbox-desktop"
                and item.get("executable")):
            print(item["executable"])
            break
    else:
        sys.exit("Cargo did not report a desktop executable")
PYTHON
)"
bundle_dir="$project_dir/build/Microsandbox Preview.app"
mkdir -p "$bundle_dir/Contents/MacOS"
# Read the inherited version from Cargo rather than maintaining a second version.
cargo metadata --locked --no-deps --format-version 1 | python3 -c '
import json, plistlib, sys
from pathlib import Path
metadata = json.load(sys.stdin)
package = next(p for p in metadata["packages"] if p["name"] == "microsandbox-desktop")
with open("packaging/macos/Info.plist", "rb") as source:
    info = plistlib.load(source)
info["CFBundleShortVersionString"] = package["version"]
info["CFBundleVersion"] = package["version"].split("-", 1)[0]
with (Path(sys.argv[1]) / "Contents/Info.plist").open("wb") as output:
    plistlib.dump(info, output)
' "$bundle_dir"
cp "$executable" "$bundle_dir/Contents/MacOS/microsandbox-desktop.new"
mv "$bundle_dir/Contents/MacOS/microsandbox-desktop.new" "$bundle_dir/Contents/MacOS/microsandbox-desktop"

echo "$bundle_dir"
