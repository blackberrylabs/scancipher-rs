#!/usr/bin/env bash
# Sign the release archives of scancipher-rs (phase 7).
#
# Usage: scripts/sign-release.sh <release-directory>
#
# For every archive (scancipher-rs-*) in the directory:
#   - refresh SHA256SUMS (SHA-256 of every archive, sorted by name)
#   - produce <archive>.minisig with the project secret key
#   - sign SHA256SUMS itself as SHA256SUMS.minisig
#
# The secret key never enters the repository. It defaults to
# ~/.minisign/scancipher-rs.key and can be moved with
# SCANCIPHER_MINISIGN_KEY; the public counterpart is committed as
# keys/scancipher.pub. Users verify with scripts/verify-release.sh.
#
# Prerequisites: minisign, and sha256sum or shasum (macOS ships
# shasum; brew install minisign provides the other one).

set -euo pipefail

if [ $# -ne 1 ]; then
    echo "usage: scripts/sign-release.sh <release-directory>" >&2
    exit 2
fi
dir=$1
key=${SCANCIPHER_MINISIGN_KEY:-$HOME/.minisign/scancipher-rs.key}
if [ ! -f "$key" ]; then
    echo "secret key not found: $key (or set SCANCIPHER_MINISIGN_KEY)" >&2
    exit 2
fi
if [ ! -d "$dir" ]; then
    echo "not a directory: $dir" >&2
    exit 2
fi
if ! command -v minisign >/dev/null; then
    echo "minisign is required (brew install minisign, or your package manager)" >&2
    exit 2
fi
# macOS does not ship sha256sum; shasum -a 256 is its equivalent.
if command -v sha256sum >/dev/null; then
    sum_files() { sha256sum "$@"; }
elif command -v shasum >/dev/null; then
    sum_files() { shasum -a 256 "$@"; }
else
    echo "sha256sum or shasum is required" >&2
    exit 2
fi

cd "$dir"
shopt -s nullglob
# Every .tar.gz in the directory, the same definition of an
# archive the verifier uses: the two scripts cannot disagree on
# what a release contains (a review caught the verifier taking
# every archive while the signer globbed scancipher-rs-* only).
archives=(*.tar.gz)
if [ ${#archives[@]} -eq 0 ]; then
    echo "no .tar.gz archive in $dir" >&2
    exit 2
fi
# A backslash or a newline in a name makes sha256sum emit its
# escaped manifest format, which the verifier's literal reader
# would then refuse - the signer refuses such names up front
# instead of producing a manifest its own verifier rejects.
for archive in "${archives[@]}"; do
    case "$archive" in
        *'\'* | *'
'*)
            echo "refusing to sign $archive: a backslash or a newline in the name breaks the manifest format" >&2
            exit 2
            ;;
    esac
done

sum_files "${archives[@]}" | sort -k2 > SHA256SUMS
for archive in "${archives[@]}"; do
    minisign -S -m "$archive" -s "$key" -x "$archive.minisig" \
        -t "scancipher-rs archive $archive"
done
minisign -S -m SHA256SUMS -s "$key" -x SHA256SUMS.minisig \
    -t "scancipher-rs release checksums"

echo "signed in $dir:"
ls -1 SHA256SUMS *.minisig
