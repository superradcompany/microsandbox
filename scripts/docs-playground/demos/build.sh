#!/bin/sh
# Build each optional tool in its own Alpine arm64 root. The browser needs
# neither a package manager nor a connection from the guest to the internet.
set -eu
test "$(uname -m)" = aarch64
apk add --no-cache erofs-utils
install() {
  root="/tmp/root-$1"
  shift
  mkdir -p "$root"
  apk --root "$root" --initdb --no-cache --keys-dir /etc/apk/keys \
    --repositories-file /etc/apk/repositories add \
    alpine-baselayout alpine-release busybox busybox-binsh musl-utils "$@"
}
pack() {
  name="$1"
  shift
  mkfs.erofs -T0 --quiet "$@" "/tmp/$name.erofs" "$root"
  cp "/tmp/$name.erofs" "/out/$name.erofs"
}

if [ "$#" -eq 0 ]; then set -- redis postgres ffmpeg scrapy terraform writer agent codex-cli ssh jupyter node pi prometheus otelcol alloy; fi
for tool in "$@"; do
  case "$tool" in
    node|pi)
      install "$tool" nodejs git bash python3
      if [ "$tool" = pi ]; then
        apk add --no-cache npm
        mkdir -p "$root/opt/pi"
        npm install --prefix "$root/opt/pi" --ignore-scripts --omit=optional --no-audit --no-fund @mariozechner/pi-coding-agent@0.73.1
      fi
      ;;
    agent) install "$tool" python3 git ;;
    ssh) install "$tool" openssh-server openssh-client ;;
    jupyter) install "$tool" python3 py3-jupyter_client py3-ipykernel py3-typing-extensions ;;
    codex-cli)
      install "$tool" python3 git bubblewrap
      apk add --no-cache ca-certificates
      cd /tmp
      wget -qO codex.tgz https://registry.npmjs.org/@openai/codex/-/codex-0.148.0-linux-arm64.tgz
      wget -qO LICENSE https://raw.githubusercontent.com/openai/codex/rust-v0.148.0/LICENSE
      echo 'feba463f31f8cda589192d5d3339359c5b35bc1366e36909a62d4e488a6822e5  codex.tgz' | sha256sum -c -
      echo 'd17f227e4df5da1600391338865ce0f3055211760a36688f816941d58232d8dc  LICENSE' | sha256sum -c -
      tar xzf codex.tgz package/vendor/aarch64-unknown-linux-musl/bin/codex
      cp package/vendor/aarch64-unknown-linux-musl/bin/codex "$root/usr/bin/"
      cp LICENSE "$root/usr/share/CODEX-LICENSE"
      ;;
    prometheus)
      install "$tool" python3 prometheus
      # The server handles both ingestion and queries. Skip the 110 MiB CLI.
      pack "$tool" --exclude-path=usr/bin/promtool
      continue
      ;;
    alloy) install "$tool" python3 alloy ;;
    otelcol)
      install "$tool" python3
      cd /tmp
      apk add --no-cache ca-certificates
      wget -qO otelcol.tar.gz https://github.com/open-telemetry/opentelemetry-collector-releases/releases/download/v0.140.0/otelcol_0.140.0_linux_arm64.tar.gz
      echo '041b9c1184c3c059454d498855a329b1b0c90ab5c970cd1069e1ddb06e69812d  otelcol.tar.gz' | sha256sum -c -
      wget -qO LICENSE https://raw.githubusercontent.com/open-telemetry/opentelemetry-collector/v0.140.0/LICENSE
      echo 'cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30  LICENSE' | sha256sum -c -
      tar xzf otelcol.tar.gz
      cp otelcol "$root/usr/bin/"
      cp LICENSE "$root/usr/share/OTELCOL-LICENSE"
      ;;
    redis) install "$tool" redis ;;
    postgres) install "$tool" postgresql17 postgresql17-client ;;
    ffmpeg) install "$tool" ffmpeg ;;
    scrapy)
      install "$tool" python3 py3-pip py3-lxml py3-twisted py3-cryptography py3-openssl py3-zope-interface py3-cssselect ca-certificates
      cp /etc/resolv.conf "$root/etc/"
      chroot "$root" python3 -m pip install --disable-pip-version-check --break-system-packages --only-binary=:all: --no-cache-dir --no-compile Scrapy==2.13.3
      : > "$root/etc/resolv.conf"
      ;;
    terraform)
      install "$tool" ca-certificates
      apk add --no-cache ca-certificates
      cd /tmp
      wget -qO cli.zip https://releases.hashicorp.com/terraform/1.13.5/terraform_1.13.5_linux_arm64.zip
      wget -qO provider.zip https://releases.hashicorp.com/terraform-provider-random/3.7.2/terraform-provider-random_3.7.2_linux_arm64.zip
      echo 'fc1ddcb403fb57e25bdbdceb1ef2b1a102650c01b4d65dd3410082d2ef8b4417  cli.zip' | sha256sum -c -
      echo 'dc76e4326aec2490c1600d6871a95e78f9050f9ce427c71707ea412a2f2f1a62  provider.zip' | sha256sum -c -
      mirror="$root/registry/registry.terraform.io/hashicorp/random/3.7.2/linux_arm64"
      mkdir -p "$mirror" "$root/opt/terraform"
      unzip -q cli.zip -d "$root/opt/terraform"
      unzip -q provider.zip -d "$mirror"
      ;;
    writer)
      install "$tool" libreoffice-writer font-dejavu
      # Networkless conversion uses only the headless VCL plugin. Exclude the
      # display and media stacks pulled in by the desktop metapackage.
      pack "$tool" \
        --exclude-regex='^usr/lib/(lib(LLVM|Qt6|gtk-|gallium|av(codec|device|filter|format)|avutil|x26|vpx|aom|dav1d|Svt|vulkan|GLX_mesa|python|gst|webkit|gfortran|jxl|openblas|XvMC)|qt6|dri|gstreamer-|python3|jvm)' \
        --exclude-regex='^usr/share/(icons|mime|misc|locale|glib-|X11|vulkan|python|gstreamer|themes|gtk-|qt6|metainfo|applications|man/)' \
        --exclude-regex='^usr/lib/libreoffice/share/(gallery|config/images_|template|wizards|Scripts|basic)'
      continue
      ;;
    *) echo "Unknown tool $tool" >&2; exit 1 ;;
  esac
  pack "$tool"
done
