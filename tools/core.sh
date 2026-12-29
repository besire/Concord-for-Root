#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/rust_env.sh
python3 -B tools/prepare_core.py
python3 -B tools/prepare_native.py
# Use the verified sources with boring-sys's default patch already applied.
# Keep CMake from searching outside PATH for any optional Go tools.
export BORING_BSSL_SOURCE_PATH=$ROOT/work/boringssl BORING_BSSL_ASSUME_PATCHED=1
export CMAKE_aarch64_linux_android=$ROOT/work/cmake-android
export CMAKE_x86_64_unknown_linux_gnu=$ROOT/work/cmake-linux
cat > "$CMAKE_aarch64_linux_android" <<'SH'
#!/bin/sh
set -eu
if [ "${1:-}" = "$BORING_BSSL_SOURCE_PATH" ]; then
  case "$0" in
    *-android) set -- "$@" -DANDROID_PLATFORM=android-24 -DCMAKE_SYSTEM_VERSION=24 -DCMAKE_HAVE_LIBC_PTHREAD=1 ;;
  esac
  # Upstream's benchmark tries to run target binaries on the build host.
  exec cmake --fresh "$@" -DBUILD_TESTING=OFF -DGO_EXECUTABLE:FILEPATH=OFF
fi
exec cmake "$@"
SH
cp "$CMAKE_aarch64_linux_android" "$CMAKE_x86_64_unknown_linux_gnu"
chmod +x "$CMAKE_x86_64_unknown_linux_gnu"
# Statically link the C++ runtime used by upstream native dependencies.
cat > "$ROOT/work/link-core" <<'SH'
#!/usr/bin/env bash
set -eu
args=()
for arg in "$@"; do
    case "$arg" in
        -lc++|-lc++_shared) args+=(-lc++_static) ;;
        *) args+=("$arg") ;;
    esac
done
exec "$CC_aarch64_linux_android" "${args[@]}" -lc++_static -lc++abi
SH
chmod +x "$CMAKE_aarch64_linux_android" "$ROOT/work/link-core"
cd "$ROOT/work/core"
# Additional features can require other patches. Do not silently reuse the
# default patched tree for an unexpected Cargo feature set.
boring_ver=$(python3 -Bc 'import json, sys; print(json.load(open(sys.argv[1]))["boringssl"]["crate"].removeprefix("boring-sys-"))' "$ROOT/sources.lock.json")
check_boring() {
  local features
  features=$(cargo tree -p concord-desktop --target "$1" --frozen -e normal,build --prefix none --format '{p}|{f}' \
    | sed -n '/^boring-sys /{s/ (\*)$//;p;}' | sort -u)
  [[ $features == "boring-sys v${boring_ver}|" ]]
}
check_boring "$target"
check_boring x86_64-unknown-linux-gnu
build=(--release --frozen -p concord-desktop --bin concord)
cargo rustc "${build[@]}" --target "$target" -- -C linker="$ROOT/work/link-core" -C link-arg=-lc++abi
install -m755 "$CARGO_TARGET_DIR/$target/release/concord" "$ROOT/work/concord-android"
"$bin/llvm-readelf" -l -d "$ROOT/work/concord-android" | grep -E 'LOAD|NEEDED|interpreter'
export CC_x86_64_unknown_linux_gnu=$(command -v clang-21)
export CXX_x86_64_unknown_linux_gnu=$(command -v clang++-21)
cargo build "${build[@]}"
install -m755 "$CARGO_TARGET_DIR/release/concord" "$ROOT/work/concord-linux"
# Both CMake invocations must have used the filtered tree and disabled
# tool discovery. Only inspect CMake's build output under this Cargo target.
for directory in "$CARGO_TARGET_DIR/$target" "$CARGO_TARGET_DIR"; do
  mapfile -t cache_files < <(find "$directory/release/build" -path '*/boring-sys*/*/build/CMakeCache.txt')
  (( ${#cache_files[@]} >= 1 ))
  for state in "${cache_files[@]}"; do
    grep -Fxq "CMAKE_HOME_DIRECTORY:INTERNAL=$BORING_BSSL_SOURCE_PATH" "$state"
    grep -Fxq 'GO_EXECUTABLE:FILEPATH=OFF' "$state"
    grep -Fxq 'BUILD_TESTING:BOOL=OFF' "$state"
  done
done
sha256sum "$ROOT/work/concord-android" "$ROOT/work/concord-linux"
