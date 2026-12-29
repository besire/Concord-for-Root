#!/usr/bin/env bash
# Offline entry point. See TESTING.md for verified inputs and isolation.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/rust_env.sh
test -r work/src.tgz || { echo "Missing the pinned upstream archive work/src.tgz" >&2; exit 1; }
bash tools/core.sh
CFR_TEST_CORE="$ROOT/work/concord-linux" bash tools/controller.sh
python3 -B tools/package.py
(cd dist && sha256sum -c SHA256SUMS)
