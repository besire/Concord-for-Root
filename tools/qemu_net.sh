#!/usr/bin/env bash
# Test-only linux-user build. Keep Ubuntu's stock emulator for the refusal tests.
set -euo pipefail
root=${CFR_BUILD:-$HOME/.cache/concord-root}/net
mkdir -p "$root"
cd "$root"
# Digest from Buildroot 2024.05 package/qemu/qemu.hash.
echo '32708ac66c30d8c892633ea968c771c1c76d597d70ddead21a0d22ccf386da69  qemu-9.0.0.tar.xz' | sha256sum -c -
for pkg in libglib2.0-dev libpcre2-dev zlib1g-dev; do
  info=$(apt-cache show "$pkg")
  sha=$(awk '/^SHA256: /{print $2;exit}' <<<"$info")
  [[ $sha =~ ^[0-9a-f]{64}$ ]]
  echo "$sha  $pkg.deb" | sha256sum -c -
  dpkg-deb -x "$pkg.deb" sysroot
done
export PKG_CONFIG_LIBDIR="$root/sysroot/usr/lib/x86_64-linux-gnu/pkgconfig"
export PKG_CONFIG_SYSROOT_DIR="$root/sysroot"
if [[ ! -d qemu-9.0.0 ]];then
  tar xf qemu-9.0.0.tar.xz
fi
cd qemu-9.0.0
# On an x86_64 host and little-endian AArch64 guest, these integer options use
# the same numbers and layout. Forward them to the real kernel, including errors.
if ! grep -q 'case IP_TRANSPARENT:' linux-user/syscall.c; then
  sed -i '/case IP_RECVTOS:/a\        case IP_TRANSPARENT:\n        case IP_RECVORIGDSTADDR:' linux-user/syscall.c
fi
# The route watcher needs rule notifications. QEMU 9 otherwise returns EINVAL
# on the first ip rule add. Both sides use the same little-endian messages.
if ! grep -q 'case RTM_NEWRULE:' linux-user/fd-trans.c; then
  sed -i '0,/case RTM_NEWROUTE:/s//case RTM_NEWRULE:\n    case RTM_DELRULE:\n        break;\n    case RTM_NEWROUTE:/' linux-user/fd-trans.c
fi
mkdir -p build-net
cd build-net
../configure --target-list=aarch64-linux-user --static --disable-docs --disable-werror --disable-download --without-default-features --enable-linux-user --disable-system
ninja -j8 qemu-aarch64
install -m755 qemu-aarch64 "$root/qemu-net"
"$root/qemu-net" --version
