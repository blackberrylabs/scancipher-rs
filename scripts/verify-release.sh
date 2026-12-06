#!/usr/bin/env bash
# Verify a release directory of scancipher-rs (phase 7).
#
# Usage: scripts/verify-release.sh <release-directory>
#
# Checks, against the committed public key (keys/scancipher.pub):
#   - SHA256SUMS matches every archive (sha256sum -c)
#   - every .minisig signature verifies (minisign -Vm)
# Any mismatch fails the script. This is the exact verification a
# user runs on a downloaded release; the release-signing test of the
# CLI crate exercises the same path in CI against a signed fixture.

set -euo pipefail

if [ $# -ne 1 ]; then
    echo "usage: scripts/verify-release.sh <release-directory>" >&2
    exit 2
fi
dir=$1
pub="$(cd "$(dirname "$0")/.." && pwd)/keys/scancipher.pub"
if [ ! -f "$pub" ]; then
    echo "public key not found: $pub" >&2
    exit 2
fi
if [ ! -d "$dir" ]; then
    echo "not a directory: $dir" >&2
    exit 2
fi

cd "$dir"
if [ ! -f SHA256SUMS ]; then
    echo "SHA256SUMS not found in $dir" >&2
    exit 2
fi
shopt -s nullglob
signatures=(*.minisig)
if [ ${#signatures[@]} -eq 0 ]; then
    echo "no .minisig signature in $dir" >&2
    exit 2
fi

sha256sum -c SHA256SUMS
for sig in "${signatures[@]}"; do
    file=${sig%.minisig}
    if [ ! -f "$file" ]; then
        echo "signature $sig has no matching file" >&2
        exit 2
    fi
    minisign -Vm "$file" -x "$sig" -p "$pub"
done
echo "release verified: checksums and ${#signatures[@]} signature(s) against $pub"
