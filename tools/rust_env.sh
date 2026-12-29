#!/usr/bin/env bash
# Source from the repository root. All caches are provisioned out of band.
set -euo pipefail
ROOT=$PWD
python3 -B tools/release_guard.py preflight
CACHE=${CFR_BUILD:-$HOME/.cache/concord-root}
export RUSTUP_TOOLCHAIN=1.100.0 CARGO_NET_OFFLINE=true
source "$HOME/.cargo/env"
export ANDROID_NDK_HOME=$CACHE/android-ndk-r28c
grep -Eq '^Pkg.Revision[[:space:]]*=[[:space:]]*28\.2\.13676358$' "$ANDROID_NDK_HOME/source.properties"
target=aarch64-linux-android
bin=$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin
test -x "$bin/aarch64-linux-android24-clang"
test "$(rustc --version | cut -d' ' -f2)" = "$RUSTUP_TOOLCHAIN"
test -d "$(rustc --target "$target" --print target-libdir)"
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-"$ROOT/work/target"}
export BINDGEN_EXTRA_CLANG_ARGS_aarch64_linux_android="--target=aarch64-linux-android24 --sysroot=$bin/../sysroot"
export CC_aarch64_linux_android=$bin/aarch64-linux-android24-clang
export CXX_aarch64_linux_android=$bin/aarch64-linux-android24-clang++
export AR_aarch64_linux_android=$bin/llvm-ar
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=$CC_aarch64_linux_android
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
# Rust diagnostics and the C/C++ __FILE__ macro must not expose local
# home or checkout names. Cargo keeps build hashes when remapping paths.
registry=$(realpath "${CARGO_HOME:-$HOME/.cargo}/registry")
map_root="--remap-path-prefix=$ROOT=/cfr --remap-path-prefix=$registry=/cargo/registry"
map_native="-ffile-prefix-map=$ROOT/work/boringssl=/cfr/boringssl -ffile-prefix-map=$CARGO_TARGET_DIR=/cfr/target -ffile-prefix-map=$registry=/cargo/registry"
export CFLAGS_aarch64_linux_android="$map_native" CXXFLAGS_aarch64_linux_android="$map_native"
export CFLAGS_x86_64_unknown_linux_gnu="$map_native" CXXFLAGS_x86_64_unknown_linux_gnu="$map_native"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="$map_root -C link-arg=-Wl,-z,max-page-size=16384"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="$map_root"
