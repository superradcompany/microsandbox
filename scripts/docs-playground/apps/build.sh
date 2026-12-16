#!/bin/sh
# Run only in the disposable Alpine arm64 builder, with /src read-only.
set -eu
test "$(uname -m)" = aarch64
cd /tmp
apk add --no-cache erofs-utils
install_root() {
  root=$1
  shift
  mkdir -p "$root"
  apk --root "$root" --initdb --no-cache --keys-dir /etc/apk/keys \
    --repositories-file /etc/apk/repositories add \
    alpine-baselayout alpine-release busybox busybox-binsh musl-utils "$@"
}
pack() {
  mkfs.erofs -T0 --quiet "/tmp/$1.erofs" "$root"
  cp "/tmp/$1.erofs" "/out/$1.erofs"
}

if [ "${1:-all}" != game ]; then
  install_root /python python3
  pack python
fi

if [ "${1:-all}" != python ]; then
  test -s /out/desktop.erofs || { echo "Build desktop.erofs first." >&2; exit 1; }
  apk add --no-cache gcc musl-dev libx11-dev make ca-certificates
  install_root /game freedoom=0.13.0-r2 freedoom-doc
  # Keep Phase 1 and its credits. Skip the other campaigns and PDF manuals.
  wad=$(find "$root/usr/share" -name freedoom1.wad | head -1)
  test -n "$wad"
  ln -s "${wad#"$root"}" "$root/freedoom1.wad"
  find "$root/usr/share" \( -name 'freedoom2.wad' -o -name 'freedm.wad' -o -name '*.pdf' \) -delete

  rev=e257a09527062bfb986b6e5e0780839b6cbd5b71
  wget -qO engine.tgz "https://codeload.github.com/ozkl/doomgeneric/tar.gz/$rev"
  echo '26f8f60daa6c6e4d3c01e5eac9fb700d592dede803d13ac848154ff356b2a2e7  engine.tgz' | sha256sum -c -
  tar xzf engine.tgz
  cd "doomgeneric-$rev/doomgeneric"
  cp /src/x11.c /src/keys.c .
  sed -i 's/doomgeneric_xlib.o/x11.o keys.o/' Makefile
  make -j3 CC=cc CFLAGS="-std=gnu11 -O2 -DNORMALUNIX -DLINUX -D_DEFAULT_SOURCE -DDOOMGENERIC_RESX=320 -DDOOMGENERIC_RESY=200" LIBS="-lm -lX11"
  strip doomgeneric
  cp doomgeneric "$root/usr/bin/"
  mkdir -p "$root/usr/share/licenses/doomgeneric"
  cp ../LICENSE "$root/usr/share/licenses/doomgeneric/"
  # Ship the corresponding engine sources and our adapter alongside the binary.
  mkdir -p "$root/usr/src/doomgeneric"
  cp *.c *.h Makefile /src/build.sh "$root/usr/src/doomgeneric/"
  # Start with the same X11 desktop as the regular demo, then add
  # the game, its license, and its corresponding source files.
  cp /out/desktop.erofs /tmp/desktop.erofs
  fsck.erofs --extract=/desktop /tmp/desktop.erofs
  cp -R "$root/usr/src" /desktop/usr/
  cp -R "$root/usr/share/"* /desktop/usr/share/
  cp -P "$root/freedoom1.wad" /desktop/
  cp "$root/usr/bin/doomgeneric" /desktop/usr/bin/freedoom
  root=/desktop
  pack freedoom-x11
fi
