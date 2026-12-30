#!/usr/bin/env bash
# Networked provisioning for a fresh GitHub-hosted Ubuntu 24.04 runner.
set -euo pipefail
cd "$(dirname "$0")/.."
lock() { jq -er ".$1" sources.lock.json; }
rust=$(lock toolchain.rust)
ndk=$(lock toolchain.ndk)
target=$(lock toolchain.target)
clang=$(lock toolchain.host_clang)
cache=$HOME/.cache/concord-root
mode=${1:-full}
mkdir -p work "$cache"

jq -er '.geodata | to_entries[] | [.key, .value.url, .value.sha256] | @tsv' sources.lock.json |
  while read -r name url sha; do
    if [[ ! -f work/$name ]]; then
      curl -fsSL --retry 4 "$url" -o "work/$name"
    fi
    echo "$sha  work/$name" | sha256sum -c -
  done

if [[ "$mode" != "--toolchains-only" ]]; then
  if [[ ! -f work/src.tgz ]]; then
    curl -fsSL --retry 4 "$(lock concord.archive)" -o work/src.tgz
  fi
  echo "$(lock concord.archive_sha256)  work/src.tgz" | sha256sum -c -
  python3 -B tools/release_guard.py preflight
  python3 -B tools/prepare_core.py
fi

if ! apt-cache policy "clang-$clang" 2>/dev/null | grep -Eq 'Candidate: [0-9]'; then
  sudo install -d -m 0755 /etc/apt/keyrings
  curl -fsSL --retry 4 https://apt.llvm.org/llvm-snapshot.gpg.key |
    gpg --dearmor | sudo tee /etc/apt/keyrings/llvm.gpg >/dev/null
  echo "deb [signed-by=/etc/apt/keyrings/llvm.gpg] https://apt.llvm.org/noble/ llvm-toolchain-noble-$clang main" |
    sudo tee /etc/apt/sources.list.d/concord-llvm.list >/dev/null
fi
sudo apt-get update -qq
sudo apt-get install -y --no-install-recommends "clang-$clang" "libclang1-$clang" \
  build-essential binutils cmake ninja-build pkg-config perl git iproute2 util-linux \
  python3-venv openssl busybox-static proot
rustup toolchain install "$rust" --profile minimal --component rustfmt,clippy --target "$target"
sdk=${ANDROID_HOME:?Android SDK required}
if [[ ! -f "$sdk/ndk/$ndk/source.properties" ]]; then
  "$sdk/cmdline-tools/latest/bin/sdkmanager" --install "ndk;$ndk"
fi
grep -Fx "Pkg.Revision = $ndk" "$sdk/ndk/$ndk/source.properties"
ln -sfnT "$sdk/ndk/$ndk" "$cache/android-ndk-r28c"

if [[ "$mode" != "--toolchains-only" ]]; then
  "$sdk/cmdline-tools/latest/bin/sdkmanager" --install 'platforms;android-36' 'build-tools;36.0.0'
  # Both path dependencies and the BoringSSL patch must be present before --frozen.
  export RUSTUP_TOOLCHAIN="$rust" CARGO_NET_OFFLINE=false
  for tree in work/core controller; do
    (cd "$tree" && cargo fetch --locked --target "$target" --target x86_64-unknown-linux-gnu)
  done
fi
