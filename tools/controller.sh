#!/usr/bin/env bash
# Build the same Rust entry point for host regression and the phone ZIP.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/rust_env.sh
python3 -B tools/prepare_core.py
export CFR_TEST_CORE=${CFR_TEST_CORE:-"$ROOT/work/concord-linux"}
test -x "$CFR_TEST_CORE" || { echo "Build the offline Linux core with tools/core.sh first." >&2; exit 1; }
cd controller
cargo fmt -p concord-control -- --check
rustfmt --edition 2024 --check share-links/lib.rs
cargo clippy --all-targets --frozen -- -D warnings
cargo clippy --frozen --target "$target" -- -D warnings
cargo test --frozen
python3 -B ../tools/rust_tests.py
cargo build --frozen --release --bin ctl
cargo build --frozen --release --bin ctl --target "$target"
install -m755 "$CARGO_TARGET_DIR/release/ctl" "$ROOT/work/ctl"
install -m755 "$CARGO_TARGET_DIR/$target/release/ctl" "$ROOT/work/ctl-android"
"$bin/llvm-readelf" -l -d "$ROOT/work/ctl-android" | grep -E 'LOAD|interpreter|NEEDED'
sha256sum "$ROOT/work/ctl" "$ROOT/work/ctl-android"
