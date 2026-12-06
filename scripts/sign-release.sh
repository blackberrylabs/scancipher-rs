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
# dotglob, the same definition of the release contents the verifier
# uses: dotted archives are signed, not ignored.
# GLOBIGNORE filters glob results after dotglob, and an inherited
# value silently re-disables it (a review re-opened the dotted-name
# hole through BASH_ENV): the scripts refuse to inherit it.
unset GLOBIGNORE
shopt -s nullglob dotglob
# Every .tar.gz in the directory, the same definition of an
# archive the verifier uses: the two scripts cannot disagree on
# what a release contains (a review caught the verifier taking
# every archive while the signer globbed scancipher-rs-* only).
archives=(*.tar.gz)
if [ ${#archives[@]} -eq 0 ]; then
    echo "no .tar.gz archive in $dir" >&2
    exit 2
fi
# A name the manifest format cannot carry verbatim is refused up
# front instead of producing a manifest the verifier rejects (or a
# tool crash): a backslash, a newline or a carriage return makes
# sha256sum emit its escaped format; a leading whitespace
# character is eaten by the verifier's field reader (a trailing
# one needs no guard here: such a name is not matched by the
# *.tar.gz glob, so it is never an archive - the verifier's
# whitelist refuses it as an unexpected file); a leading dash is
# read as an option by the checksum tools (the -- separator
# covers that one).
for archive in "${archives[@]}"; do
    case "$archive" in
        *'\'* | *$'\n'* | *$'\r'*)
            echo "refusing to sign $archive: a backslash, a newline or a carriage return in the name breaks the manifest format" >&2
            exit 2
            ;;
    esac
    if [[ $archive == [[:space:]]* ]]; then
        echo "refusing to sign $archive: a leading whitespace character in the name breaks the manifest format" >&2
        exit 2
    fi
done

sum_files -- "${archives[@]}" | sort -k2 > SHA256SUMS
for archive in "${archives[@]}"; do
    minisign -S -m "$archive" -s "$key" -x "$archive.minisig" \
        -t "scancipher-rs archive $archive"
done
minisign -S -m SHA256SUMS -s "$key" -x SHA256SUMS.minisig \
    -t "scancipher-rs release checksums"

echo "signed in $dir:"
ls -1 SHA256SUMS -- *.minisig
