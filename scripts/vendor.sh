#!/usr/bin/env bash
# Vendor the workspace dependencies for an offline, locked build
# (specification section 11: reproducible artifacts).
#
# Usage: scripts/vendor.sh [target-dir]     (default: ./vendor)
#
# Downloads every dependency of the locked workspace into the
# directory and writes .cargo/config.toml pointing cargo at it.
# The vendor tree is NOT committed: the gui crate pulls the whole
# Tauri stack (hundreds of megabytes); the repository stays light
# and the reproducibility argument rests on Cargo.lock (committed,
# exact versions) plus the vendor directory produced by this script
# from that lockfile.
#
# After running it, verify the offline build:
#   cargo build --locked --offline -p scancipher-rs

set -euo pipefail

dir=${1:-vendor}
if [ -f "$dir" ]; then
    echo "not a directory: $dir" >&2
    exit 2
fi
mkdir -p .cargo
if [ -f .cargo/config.toml ]; then
    echo "refusing to overwrite the existing .cargo/config.toml" >&2
    exit 2
fi

cargo vendor --locked "$dir" > .cargo/config.toml
echo "vendored into $dir and wrote .cargo/config.toml"
echo "verify with: cargo build --locked --offline -p scancipher-rs"
