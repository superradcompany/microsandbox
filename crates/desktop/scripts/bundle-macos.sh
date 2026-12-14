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
bundle_dir="$project_dir/build/Microsandbox.app"
: "${MSB_DESKTOP_RUNTIME_DIR:?Set MSB_DESKTOP_RUNTIME_DIR to the matching runtime built from this checkout}"
runtime_dir="$(cd -- "$MSB_DESKTOP_RUNTIME_DIR" && pwd)"
[[ -f "$runtime_dir/bin/msb" && -f "$runtime_dir/lib/libkrunfw.5.dylib" ]] || {
    echo 'Runtime directory must contain bin/msb and lib/libkrunfw.5.dylib' >&2
    exit 1
}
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
python3 - "$runtime_dir/bin/msb" "$bundle_dir/Contents/Info.plist" <<'PYTHON'
import plistlib, subprocess, sys
with open(sys.argv[2], "rb") as source:
    version = plistlib.load(source)["CFBundleShortVersionString"]
actual = subprocess.check_output([sys.argv[1], "--version"], text=True).strip().split()
if len(actual) != 2 or actual[1] != version:
    sys.exit(f"Runtime version must match desktop {version}: {actual}")
PYTHON
mkdir -p "$bundle_dir/Contents/Resources/runtime/bin" "$bundle_dir/Contents/Resources/runtime/lib"
cp "$runtime_dir/bin/msb" "$bundle_dir/Contents/Resources/runtime/bin/msb"
cp "$runtime_dir/lib/libkrunfw.5.dylib" "$bundle_dir/Contents/Resources/runtime/lib/libkrunfw.5.dylib"
codesign --entitlements "$project_dir/../../msb-entitlements.plist" --force -s - "$bundle_dir/Contents/Resources/runtime/bin/msb"
cp "$executable" "$bundle_dir/Contents/MacOS/microsandbox-desktop.new"
mv "$bundle_dir/Contents/MacOS/microsandbox-desktop.new" "$bundle_dir/Contents/MacOS/microsandbox-desktop"

echo "$bundle_dir"
