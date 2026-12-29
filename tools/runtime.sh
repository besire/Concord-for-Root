#!/usr/bin/env bash
# Optional, user-space Android smoke test dependencies for Ubuntu x86_64.
set -euo pipefail
cache=${CFR_BUILD:-$HOME/.cache/concord-root}
mkdir -p "$cache/qemu"
cd "$cache/qemu"
deb(){
 local name=$1 sha=$2
 echo "$sha  $name.deb" | sha256sum -c -
 if [[ $name == q ]]; then
   dpkg-deb --fsys-tarfile q.deb | tar xf - ./usr/bin/qemu-aarch64-static
 else
   dpkg-deb -x "$name.deb" .
 fi
}
deb q e94a0792dcb65442162635e5c59edde797de30e883e3b6f41927cb9fcdd1dcb2
deb libtalloc2 c9728388084bdccdbcfb3e97358535431855f4ce57992c2a775534dc1bd4935f
deb proot 01a5d27c4ac16e184bdb356c9e69fa7d494325ac653c4cd64fae4c3fc63cdbbb
deb busybox 944b2728f53ceb3916cec2c962873c9951e612408099601751db2a0a5d81e0ed
echo '83bf0dce249728dae48149b80d28b48115c54adad95a352120d58a6ac669d1fc  runtime.apex' |sha256sum -c -
unzip -p runtime.apex apex_payload.img >runtime.img
mkdir -p system/bin system/lib64/bionic
debugfs -R 'dump bin/linker64 system/bin/linker64' runtime.img
chmod +x system/bin/linker64
for name in libc.so libm.so libdl.so;do
 debugfs -R "dump lib64/bionic/$name system/lib64/bionic/$name" runtime.img
 test -s system/lib64/bionic/$name
done
# Legacy ZIP upgrade fixtures use the liblog interface. No logcat is emulated.
cp "$cache/android-ndk-r28c/toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib/aarch64-linux-android/24/liblog.so" system/lib64/
