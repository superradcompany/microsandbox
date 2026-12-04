#!/usr/bin/env bash
set -euo pipefail

# Build libkrunfw or kernel.c artifacts for CI.
#
# Keeping the version, ABI, and build commands in one small script lets
# workflow cache keys hash this file instead of the entire check*.yml workflow,
# so unrelated CI edits do not invalidate libkrunfw/kernel caches.

LIBKRUNFW_VERSION="${LIBKRUNFW_VERSION:-5.6.1}"
LIBKRUNFW_ABI="${LIBKRUNFW_ABI:-5}"

mode="${1:-}"
case "$mode" in
  kernel-aarch64)
    cd vendor/libkrunfw
    make -j"$(nproc)"
    ;;
  kernel-windows-x86_64)
    cd vendor/libkrunfw
    make -j"$(nproc)" OS=Windows kernel.c
    ;;
  linux)
    cd vendor/libkrunfw
    make -j"$(nproc)"
    cd ../..
    mkdir -p build
    cp "vendor/libkrunfw/libkrunfw.so.${LIBKRUNFW_VERSION}" build/
    cd build
    ln -sf "libkrunfw.so.${LIBKRUNFW_VERSION}" "libkrunfw.so.${LIBKRUNFW_ABI}"
    ln -sf "libkrunfw.so.${LIBKRUNFW_ABI}" libkrunfw.so
    ;;
  macos)
    cd vendor/libkrunfw
    # Homebrew rewrites the dylib ID when relocating its bottle. Reserve
    # load-command space so its longer cellar path fits without relinking.
    cc -fPIC "-DABI_VERSION=${LIBKRUNFW_ABI}" -shared -Wl,-headerpad_max_install_names \
      -o "libkrunfw.${LIBKRUNFW_ABI}.dylib" kernel.c
    cd ../..
    mkdir -p build
    cp "vendor/libkrunfw/libkrunfw.${LIBKRUNFW_ABI}.dylib" build/
    cd build
    ln -sf "libkrunfw.${LIBKRUNFW_ABI}.dylib" libkrunfw.dylib
    ;;
  *)
    echo "usage: $0 {kernel-aarch64|kernel-windows-x86_64|linux|macos}" >&2
    exit 2
    ;;
esac
