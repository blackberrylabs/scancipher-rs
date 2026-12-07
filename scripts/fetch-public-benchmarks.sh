#!/usr/bin/env bash
# Fetch the public cryptographic-misuse benchmarks used by the
# recall baseline of docs/public-benchmarks.md, into a cache
# directory inside the repository's ignored build folder (default
# <repo>/target/public-benchmarks).
#
# Every source is fetched by a plain HTTP GET from its public URL,
# pinned by SHA-256, and extracted only when the hash verifies.
# Nothing is vendored into the repository: the two Juliet archives
# weigh 77 MB and 153 MB, and the two Java benchmark tarballs are
# kept out of the tree as well so the measurement data stays
# reproducible from these pinned references alone.
#
# Licenses of the fetched data:
#   - CamBench (CROSSINGTUD/CamBench, commit 3c5aeb7): Apache-2.0,
#     compatible with this project's Apache-2.0 and with deny.toml.
#   - CryptoAPI-Bench (CryptoAPI-Bench/CryptoAPI-Bench, commit
#     e6b6b50): MIT, compatible with this project's Apache-2.0 and
#     with deny.toml.
#   - Juliet Test Suite for Java 1.3 and for C/C++ 1.3 (NIST SARD):
#     public domain per 17 USC 105, CC0 1.0 for foreign rights.
# Only the cryptographic CWE directories of the Juliet suites are
# extracted (CWE-321, CWE-325, CWE-327, CWE-328, CWE-329, CWE-338,
# CWE-759, CWE-760 for Java; CWE-321, CWE-325, CWE-327, CWE-328,
# CWE-338 for C/C++); the full archives stay compressed in the cache.
#
# Usage: scripts/fetch-public-benchmarks.sh [cache-dir]
# Prerequisites: curl, sha256sum, tar, unzip.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE="${1:-${SCANCIPHER_BENCH_CACHE:-$REPO_ROOT/target/public-benchmarks}}"
ARCHIVES="$CACHE/archives"
BENCH="$CACHE/bench"

fetch() {
    # fetch <name> <url> <sha256>
    local name="$1" url="$2" sha="$3"
    local archive="$ARCHIVES/$name"
    if [[ -f "$archive" ]]; then
        echo "$sha  $archive" | sha256sum --check --status \
            || { echo "ERROR: $archive exists but its SHA-256 does not match the pinned value" >&2; exit 1; }
        echo "$name: archive already in cache, hash verified"
        return 0
    fi
    echo "$name: downloading $url"
    mkdir -p "$ARCHIVES"
    curl --fail --location --silent --show-error --retry 2 --get "$url" --output "$archive"
    echo "$sha  $archive" | sha256sum --check --status \
        || { echo "ERROR: SHA-256 mismatch for $archive, expected $sha" >&2; rm -f "$archive"; exit 1; }
}

# name|url|sha256. Archive names keep their original extension,
# unzip matches its extraction patterns differently otherwise.
readonly SOURCES="\
cambench.tar.gz|https://codeload.github.com/CROSSINGTUD/CamBench/tar.gz/3c5aeb7151fbee0074520a3730f71d299e18b20d|af5fbf69bb10dcc23593aa8f2359f2de28900cf8ef2a79a250120c413e799664
cryptoapi-bench.tar.gz|https://codeload.github.com/CryptoAPI-Bench/CryptoAPI-Bench/tar.gz/e6b6b50fef6970151300c1ac2de62e188ba6de19|ceb16a333d356e5b903c2e251b78b270ee13c2774e69b7dda493d79ea886bd2d
juliet-java-1.3.zip|https://samate.nist.gov/SARD/downloads/test-suites/2017-10-01-juliet-test-suite-for-java-v1-3.zip|d985f4177c2bcd7b03455a05c1c8f2e755f55c9eb250accd052f05f877347e60
juliet-c-cpp-1.3.zip|https://samate.nist.gov/SARD/downloads/test-suites/2017-10-01-juliet-test-suite-for-c-cplusplus-v1-3.zip|ada9d7e1c323d283446df3f55bdee0d00bda1fed786785fe98764d58688f38eb"

while IFS='|' read -r name url sha; do
    fetch "$name" "$url" "$sha"
done <<< "$SOURCES"

mkdir -p "$BENCH"

# CamBench: the whole repository (Apache-2.0), tarball root named
# CamBench-<commit>.
if [[ ! -d "$BENCH/cambench" ]]; then
    echo "cambench: extracting"
    tar -xzf "$ARCHIVES/cambench.tar.gz" -C "$BENCH"
    mv "$BENCH"/CamBench-3c5aeb7151fbee0074520a3730f71d299e18b20d "$BENCH/cambench"
fi

# CryptoAPI-Bench: the whole repository (MIT).
if [[ ! -d "$BENCH/cryptoapi-bench" ]]; then
    echo "cryptoapi-bench: extracting"
    tar -xzf "$ARCHIVES/cryptoapi-bench.tar.gz" -C "$BENCH"
    mv "$BENCH"/CryptoAPI-Bench-e6b6b50fef6970151300c1ac2de62e188ba6de19 "$BENCH/cryptoapi-bench"
fi

# Juliet Java 1.3 (public domain): only the cryptographic CWE
# directories; the archive holds the full 80,000-file suite. The
# patterns stay short (CWE number only): unzip silently matches
# nothing when a member pattern grows past a few dozen characters,
# and CWE numbers are unique prefixes.
readonly JULIET_JAVA_CWES="CWE321 CWE325 CWE327 CWE328 CWE329 CWE338 CWE759 CWE760"
if [[ ! -d "$BENCH/juliet-java" ]]; then
    echo "juliet-java: extracting the cryptographic CWE directories"
    patterns=()
    for cwe in $JULIET_JAVA_CWES; do patterns+=("*/testcases/${cwe}_*"); done
    unzip -q "$ARCHIVES/juliet-java-1.3.zip" "${patterns[@]}" -d "$BENCH/juliet-java"
fi

# Juliet C/C++ 1.3 (public domain): same restriction.
readonly JULIET_C_CWES="CWE321 CWE325 CWE327 CWE328 CWE338"
if [[ ! -d "$BENCH/juliet-c" ]]; then
    echo "juliet-c: extracting the cryptographic CWE directories"
    patterns=()
    for cwe in $JULIET_C_CWES; do patterns+=("*/testcases/${cwe}_*"); done
    unzip -q "$ARCHIVES/juliet-c-cpp-1.3.zip" "${patterns[@]}" -d "$BENCH/juliet-c"
fi

echo
echo "Benchmarks ready under $BENCH:"
echo "  cambench        $(find "$BENCH/cambench/CamBench_Cap" -name '*.java' | wc -l) Java files (CamBench_Cap)"
echo "  cryptoapi-bench $(find "$BENCH/cryptoapi-bench" -name '*.java' | wc -l) Java files"
echo "  juliet-java     $(find "$BENCH/juliet-java" -name '*.java' | wc -l) Java files (crypto CWEs)"
echo "  juliet-c        $(find "$BENCH/juliet-c" -name '*.c' | wc -l) C files (crypto CWEs)"
