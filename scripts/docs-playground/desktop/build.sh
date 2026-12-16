#!/bin/sh
# Run inside a disposable Alpine 3.24 arm64 VM. Only /out is written on the host.
set -eu
test "$(uname -m)" = aarch64
source=$(cd "$(dirname "$0")" && pwd)
root=/rootfs
mkdir -p "$root"
apk add --no-cache erofs-utils cmd:rsvg-convert patch gcc libxext-dev musl-dev linux-headers libxcomposite-dev libx11-dev libxtst-dev libxdamage-dev \
  meson samurai pkgconf xz libxfont2-dev libxkbfile-dev libxshmfence-dev libxcvt-dev \
  pixman-dev nettle-dev xkeyboard-config xkbcomp g++ make libxft-dev libpng-dev \
  libjpeg-turbo-dev zlib-dev bzip2-dev ca-certificates

# Build a clean root, excluding the compiler and development headers.
apk --root "$root" --initdb --no-cache --keys-dir /etc/apk/keys \
  --repositories-file /etc/apk/repositories add \
  alpine-baselayout alpine-release busybox busybox-binsh musl-utils apk-tools xterm jwm \
  font-dejavu font-misc-misc font-cursor-misc xeyes xclock xkbcomp xkeyboard-config \
  libxtst libxcomposite libxdamage libxfont2 libxdmcp nettle pixman libstdc++ libjpeg-turbo libxft libpng libbz2

# Both packaged Xvfb and FOX pull in Mesa and LLVM. Build just the 2D versions.
# Source checksums come from Alpine's 3.24 community APKBUILD files.
cd /tmp
wget -O xorg-server-21.1.26.tar.xz https://www.x.org/releases/individual/xserver/xorg-server-21.1.26.tar.xz
wget -O fox-1.6.59.tar.gz https://distfiles.alpinelinux.org/distfiles/v3.24/fox-1.6.59.tar.gz
sha512sum -c - <<'CHECKSUMS'
dbf13bcfc3f6bcc0d2ad201d993003d0f4e583f1eae8e39f9a4c13418ac1ce459ba3f1f79a060b98f6731839048e1962b2f03e6aaf1b03b3fa83bdfc01eddd86  xorg-server-21.1.26.tar.xz
c5b94947ffaedb4770cc70ab064c436c5ac605268f7f6146552d91b8769ff3258b29cdeb2e68af203ae410186296aaa58c7f017cf3e84ed721a6ed021cd188a0  fox-1.6.59.tar.gz
CHECKSUMS

tar xf xorg-server-21.1.26.tar.xz
cd xorg-server-21.1.26
export NINJA=samu
meson setup build --prefix=/usr --buildtype=release -Dxorg=false -Dxnest=false -Dxvfb=true \
  -Dglx=false -Dglamor=false -Dudev=false -Dudev_kms=false -Dpciaccess=false \
  -Dsecure-rpc=false -Dxdmcp=false -Dxdm-auth-1=false -Ddocs=false -Ddevel-docs=false \
  -Ddri1=false -Ddri2=false -Ddri3=false -Dxkb_output_dir=/tmp -Dsha1=libnettle \
  -Ddefault_font_path=/usr/share/fonts/misc,built-ins
samu -C build -j3 hw/vfb/Xvfb
strip build/hw/vfb/Xvfb
mkdir -p "$root/usr/share/licenses/fox"
cp build/hw/vfb/Xvfb "$root/usr/bin/"
cp COPYING "$root/usr/share/licenses/Xvfb"

cd /tmp
tar xf fox-1.6.59.tar.gz
cd fox-1.6.59
# The FOX registry covers colors and fonts. Layout and toolbar labels live in C++.
patch -p1 < "$source/fox-layout.patch"
CXXFLAGS="-O1 -std=gnu++11" ./configure --prefix=/usr --disable-static --with-opengl=no --with-xft=yes --build=aarch64-linux-musl
for dir in utils src pathfinder adie calculator; do make -C "$dir" -j3; done
cp -L src/.libs/libFOX-1.6.so.0 "$root/usr/lib/libFOX-1.6.so.0"
cp LICENSE LICENSE_ADDENDUM "$root/usr/share/licenses/fox/"
cp pathfinder/.libs/PathFinder adie/.libs/adie adie/Adie.stx calculator/.libs/calculator "$root/usr/bin/"
strip "$root/usr/lib/libFOX-1.6.so.0" "$root/usr/bin/PathFinder" "$root/usr/bin/adie" "$root/usr/bin/calculator"

cc -Os -Wall -Wextra -s -o "$root/usr/bin/msb-display" "$source/display.c" -lX11 -lXtst -lXdamage
cc -Wall -Wextra -o /tmp/test-repaint "$source/repaint.test.c"
/tmp/test-repaint
cc -Os -Wall -Wextra -s -o "$root/usr/bin/msb-windows" "$source/windows.c" -lX11 -lXtst -lXdamage -lXcomposite
cc -Os -Wall -Wextra -s -o "$root/usr/bin/round-dock" "$source/round-dock.c" -lX11 -lXext
cp "$source/terminal" "$source/start-desktop" "$source/start-windows" "$root/usr/bin/"
chmod +x "$root/usr/bin/terminal" "$root/usr/bin/start-desktop" "$root/usr/bin/start-windows"
cp "$source/wallpaper.svg" "$root/usr/share/"
mkdir -p "$root/usr/share/msb"
cp "$source"/icons/*.svg "$source/terminal.svg" "$source/Xresources" "$source/welcome" "$source/welcome-hd" "$root/usr/share/msb/"
# FOX uses its own resource files and bitmap icons. Rasterize at build time
# so the guest only needs the PNG decoder already used by PathFinder.
mkdir -p "$root/etc/foxrc"
cp "$source"/foxrc/* "$root/etc/foxrc/"
# The same Fontsource package supplies the browser and the Linux apps.
# Preserve the original font for standalone image builds without the mount.
if [ -d /maple/files ]; then
  mkdir -p "$root/usr/share/fonts/maple" "$root/usr/share/licenses/maple"
  for weight in 400 700; do
    cp "/maple/files/maple-mono-latin-$weight-normal.woff2" "$root/usr/share/fonts/maple/"
  done
  cp /maple/LICENSE "$root/usr/share/licenses/maple/"
  # APK cached the parent directory before Maple was copied. Rebuild it
  # with the same timestamps as the EROFS image so Xft sees both weights.
  SOURCE_DATE_EPOCH=0 chroot "$root" fc-cache -f /usr/share/fonts
  chroot "$root" fc-match -f '%{family}' 'Maple Mono' | grep -qx 'Maple Mono'
else
  sed -i 's/Maple Mono/DejaVu Sans Mono/g' "$root/usr/bin/terminal" "$root/etc/foxrc/Adie" "$root/etc/foxrc/Calculator"
fi

for icon in files page; do
  for size in 18 36 48 96; do
    rsvg-convert -w "$size" -h "$size" "$source/icons/$icon.svg" -o "$root/usr/share/msb/$icon-$size.png"
  done
done
mkdir -p "$root/root/Documents" "$root/root/Downloads"
cp "$source/jwmrc" "$root/root/.jwmrc"
printf '%s\n' 'Edit this line and save with Ctrl+S.' 'Then run cat ~/hello.txt in Terminal.' > "$root/root/hello.txt"

mkfs.erofs -T0 --quiet /tmp/desktop.erofs "$root"
cp /tmp/desktop.erofs /out/desktop.erofs
