#!/bin/sh
# Assemble a relocatable shell so even the glibc and BusyBox presets
# can run the same prompt without changing their login or system shells.
set -eu
test "$(uname -m)" = aarch64
apk add --no-cache patchelf zsh=5.9-r7 zsh-theme-powerlevel10k=1.20.0-r0 tmux=3.7c-r0 ncurses-terminfo-base >/dev/null
base=/opt/msb-shell
mkdir -p "$base"/bin "$base"/lib "$base"/functions "$base"/etc "$base"/terminfo
cp -L /lib/ld-musl-aarch64.so.1 /usr/lib/libcap.so.2 /usr/lib/libncursesw.so.6 /usr/lib/libevent_core-2.1.so.7 "$base/lib/"
cp /bin/zsh /usr/bin/tmux "$base/bin/"
for binary in "$base/bin/"*; do
    patchelf --set-interpreter "$base/lib/ld-musl-aarch64.so.1" --set-rpath "$base/lib" "$binary"
done
cp -R /usr/lib/zsh/5.9/zsh "$base/lib/"
cp /usr/share/zsh/functions/Misc/add-zsh-hook "$base/functions/"
cp -R /usr/share/zsh/plugins/powerlevel10k "$base/p10k"
for name in xterm xterm-256color screen screen-256color tmux tmux-256color; do
    sub=$(printf %s "$name" | cut -c1)
    if [ -e /etc/terminfo/"$sub"/"$name" ]; then
        mkdir -p "$base/terminfo/$sub"
        cp -L /etc/terminfo/"$sub"/"$name" "$base/terminfo/$sub/"
    fi
done
cp /src/zshenv "$base/etc/.zshenv"
cp /src/zshrc "$base/etc/.zshrc"
cp /src/tmux.conf "$base/etc/"
tar -C /opt -cf /out/shell.tar msb-shell
