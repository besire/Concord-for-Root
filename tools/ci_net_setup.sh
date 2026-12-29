#!/usr/bin/env bash
# Fetch the test inputs verified and extracted by the three offline scripts below.
set -euo pipefail
cd "$(dirname "$0")/.."
cache=${CFR_BUILD:-$HOME/.cache/concord-root}
mkdir -p "$cache/qemu" "$cache/net"
ubuntu=https://snapshot.ubuntu.com/ubuntu/20261221T160000Z/pool
curl -fsSL --retry 4 "$ubuntu/universe/q/qemu/qemu-user-static_8.2.2+ds-0ubuntu1.20_amd64.deb" -o "$cache/qemu/q.deb"
curl -fsSL --retry 4 "$ubuntu/main/t/talloc/libtalloc2_2.4.2-1build2_amd64.deb" -o "$cache/qemu/libtalloc2.deb"
curl -fsSL --retry 4 "$ubuntu/universe/p/proot/proot_5.1.0-1.3_amd64.deb" -o "$cache/qemu/proot.deb"
curl -fsSL --retry 4 "$ubuntu/main/b/busybox/busybox-static_1.36.1-6ubuntu3.1_amd64.deb" -o "$cache/qemu/busybox.deb"
curl -fsSL --retry 4 'https://android.googlesource.com/platform/prebuilts/runtime/+/98857cec0a64b4524a3d1acfa9848dd7a8f3487b/mainline/runtime/apex/com.android.runtime-arm64.apex?format=TEXT' |
  base64 -d > "$cache/qemu/runtime.apex"
bash tools/runtime.sh

for pkg in iptables libip4tc2 libip6tc2 libxtables12 libnfnetlink0 libnetfilter-conntrack3 \
    libmnl0 libnftnl11 libglib2.0-dev libpcre2-dev zlib1g-dev; do
  info=$(apt-cache show "$pkg")
  file=$(awk '/^Filename: /{print $2;exit}' <<<"$info")
  curl -fsSL --retry 4 "https://archive.ubuntu.com/ubuntu/$file" -o "$cache/net/$pkg.deb"
done
bash tools/net_deps.sh
curl -fsSL --retry 4 https://download.qemu.org/qemu-9.0.0.tar.xz -o "$cache/net/qemu-9.0.0.tar.xz"
bash tools/qemu_net.sh
