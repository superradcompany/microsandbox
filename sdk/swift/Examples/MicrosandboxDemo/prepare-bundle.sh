#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd)"
OUT_DIR="${1:-$SCRIPT_DIR/WebViewBundle}"

echo "==> Building @microsandbox/unkernel WebView runtime bundle -> $OUT_DIR"
node "$REPO_ROOT/packages/unkernel-runtime/scripts/build-webview-bundle.mjs" --out "$OUT_DIR"

mkdir -p "$OUT_DIR/images"
ALPINE_CANDIDATES=(
  "${ALPINE_EROFS:-}"
  "$HOME/.cache/unkernel/v0.3.0-261208-e33fa0c/alpine.erofs"
  "$HOME/.cache/unkernel/url-a05db04d69ef/alpine.erofs"
)
ALPINE_SRC=""
for p in "${ALPINE_CANDIDATES[@]}"; do
  if [[ -n "$p" && -f "$p" ]]; then
    ALPINE_SRC="$p"
    break
  fi
done

if [[ -z "$ALPINE_SRC" ]]; then
  echo "==> Downloading alpine.erofs..."
  curl -fsSL "https://github.com/pithings/unkernel/releases/download/v0.3.0-261208-e33fa0c/alpine.erofs" \
    -o "$OUT_DIR/images/alpine.erofs"
else
  cp "$ALPINE_SRC" "$OUT_DIR/images/alpine.erofs"
fi

echo "==> Bundle ready in $OUT_DIR:"
ls -lh "$OUT_DIR" "$OUT_DIR/images"
