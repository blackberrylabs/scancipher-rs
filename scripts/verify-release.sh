#!/usr/bin/env bash
# Verify a release directory of scancipher-rs (phase 7).
#
# Usage: scripts/verify-release.sh <release-directory>
#
# Against the committed public key (keys/scancipher.pub), in this
# order:
#   1. SHA256SUMS.minisig must exist and verify: the signed manifest
#      names exactly what a complete release is.
#   2. Every archive in the directory, whatever its name, is
#      listed in SHA256SUMS, and every line of SHA256SUMS names a
#      file that is present - a release with a removed archive and
#      a doctored manifest fails here, not silently, and so does a
#      foreign-named archive smuggled next to the real ones.
#   3. The checksums match (sha256sum -c).
#   4. Every archive carries a .minisig that verifies.
#
# A release is complete or the verification fails: an unsigned file
# added to the directory, a missing SHA256SUMS.minisig, an archive
# dropped with its manifest line - all of these are refusals.
#
# Prerequisites: minisign, and sha256sum or shasum (macOS ships
# shasum; brew install minisign provides the other one).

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
if ! command -v minisign >/dev/null; then
    echo "minisign is required (brew install minisign, or your package manager)" >&2
    exit 2
fi
# macOS does not ship sha256sum; shasum -a 256 is its equivalent.
if command -v sha256sum >/dev/null; then
    check() { sha256sum -c "$1"; }
elif command -v shasum >/dev/null; then
    check() { shasum -a 256 -c "$1"; }
else
    echo "sha256sum or shasum is required" >&2
    exit 2
fi

cd "$dir"
# dotglob: a dotted name must not slip between the globs - a
# review hid an unsigned archive as .scancipher-rs-1.0.0.tar.gz and
# the verifier printed green, because * and *.tar.gz never match
# dot files. Every entry in the directory is checked, whatever its
# name, dotted included (a stray .DS_Store in a download directory
# is refused too: that is what "nothing else" costs, stated in the
# runbook).
# GLOBIGNORE filters glob results after dotglob, and an inherited
# value silently re-disables it (a review re-opened the dotted-name
# hole through BASH_ENV): the scripts refuse to inherit it.
unset GLOBIGNORE
shopt -s nullglob dotglob
# Every archive in the directory, whatever its name: the signed
# manifest defines the release, and an archive that is not listed
# has no business being there - a name outside the scancipher-rs-*
# pattern is refused exactly like an uncovered scancipher-rs-*
# one (a review measured that pinning the glob here let a forged
# foreign-named archive verify green).
archives=(*.tar.gz)
if [ ${#archives[@]} -eq 0 ]; then
    echo "no .tar.gz archive in $dir" >&2
    exit 2
fi

# 1. The signed manifest first: without it, what follows would
#    verify only what an attacker chose to leave in place.
if [ ! -f SHA256SUMS.minisig ]; then
    echo "SHA256SUMS.minisig not found in $dir: the manifest itself must be signed" >&2
    exit 2
fi
if [ ! -f SHA256SUMS ]; then
    echo "SHA256SUMS not found in $dir" >&2
    exit 2
fi
minisign -Vm SHA256SUMS -x SHA256SUMS.minisig -p "$pub"

# 2. Completeness: every archive in the directory, whatever its
#    name, is listed in SHA256SUMS, and every line of SHA256SUMS
#    names a file that is present. The membership test compares
#    whole names with shell string equality - no regex, and no
#    external tool that transforms the name on the way in: the
#    reviews smuggled a name past a grep (the dot matched the
#    dash), then past an awk -v assignment (backslash escapes
#    turned \170 into x, so the name became another name inside
#    the comparison). The shell reader also keeps names with
#    spaces intact, which awk's field splitting did not.
listed() {
    local want=$1 _sum name
    while read -r _sum name; do
        [ -z "${_sum:-}" ] && continue
        [ "$name" = "$want" ] && return 0
    done < SHA256SUMS
    return 1
}
for archive in "${archives[@]}"; do
    if ! listed "$archive"; then
        echo "$archive is not covered by SHA256SUMS" >&2
        exit 1
    fi
done
while read -r _sum file; do
    # A blank line (a hand-edited manifest) is not a missing file.
    [ -z "${_sum:-}" ] && continue
    if [ -z "${file:-}" ]; then
        echo "SHA256SUMS has a malformed line with no file name" >&2
        exit 1
    fi
    if [ ! -f "$file" ]; then
        echo "SHA256SUMS lists $file, which is not in the directory" >&2
        exit 1
    fi
done < SHA256SUMS
for file in *; do
    case "$file" in
        SHA256SUMS | SHA256SUMS.minisig) ;;
        *.tar.gz | *.tar.gz.minisig) ;;
        *)
            echo "unexpected file in the release directory: $file" >&2
            exit 1
            ;;
    esac
done
for sig in *.tar.gz.minisig; do
    if [ ! -f "${sig%.minisig}" ]; then
        echo "orphaned signature: $sig has no archive" >&2
        exit 1
    fi
done

# 3. The checksums.
check SHA256SUMS

# 4. Every archive signed.
for archive in "${archives[@]}"; do
    if [ ! -f "$archive.minisig" ]; then
        echo "$archive has no signature" >&2
        exit 1
    fi
    minisign -Vm "$archive" -x "$archive.minisig" -p "$pub"
done

echo "release verified: ${#archives[@]} archive(s), signed manifest, checksums and per-archive signatures against $pub"
