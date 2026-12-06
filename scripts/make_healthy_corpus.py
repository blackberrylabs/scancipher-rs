#!/usr/bin/env python3
"""Build the healthy corpus for scancipher-rs false-positive measurement.

Downloads three pinned upstream tarballs and extracts a deterministic
subset of scannable files per repository (sorted paths, first N), plus
SHA-256 sums. The script is the provenance record: it is NOT run in
CI, the extracted subset is vendored into the repository.

Usage: make_healthy_corpus.py [files_per_repo]
"""

import hashlib
import os
import subprocess
import sys
import tarfile

REPOS = [
    {
        "slug": "django",
        "repo": "django/django",
        "tag": "6.1",
        "prefix": "django/",  # upstream subpath to scan
        "extensions": (".py",),
    },
    {
        "slug": "kubernetes",
        "repo": "kubernetes/kubernetes",
        "tag": "v1.37.3",
        "prefix": "staging/src/k8s.io/",  # upstream subpath to scan
        "extensions": (".go",),
    },
    {
        "slug": "rust",
        "repo": "rust-lang/rust",
        "tag": "1.99.1",
        "prefix": "library/",  # upstream subpath to scan
        "extensions": (".rs",),
    },
]

ROOT = os.path.join(os.path.dirname(__file__), "..", "corpus", "healthy")


def main() -> None:
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 1000
    for spec in REPOS:
        target = os.path.join(ROOT, spec["slug"])
        os.makedirs(target, exist_ok=True)
        url = f"https://codeload.github.com/{spec['repo']}/tar.gz/refs/tags/{spec['tag']}"
        archive = f"/tmp/{spec['slug']}-{spec['tag']}.tar.gz"
        if not os.path.exists(archive):
            print(f"downloading {url}")
            subprocess.check_call(["curl", "-sSL", "-o", archive, url])

        with tarfile.open(archive, "r:gz") as tar:
            wanted = []
            for member in tar.getmembers():
                if not member.isfile():
                    continue
                name = member.name
                head = name.split("/", 1)
                if len(head) != 2:
                    continue
                relative = head[1]
                if not relative.startswith(spec["prefix"]):
                    continue
                if not relative.endswith(spec["extensions"]):
                    continue
                if member.size > 512 * 1024:
                    continue
                wanted.append(relative)
            wanted.sort()
            selected = wanted[:count]
            for relative in selected:
                member = tar.getmember(f"{head_of(spec, relative)}{relative}")
                destination = os.path.join(target, relative)
                os.makedirs(os.path.dirname(destination), exist_ok=True)
                with tar.extractfile(member) as source, open(destination, "wb") as out:
                    out.write(source.read())
            print(f"{spec['slug']}: {len(selected)} files extracted")

        with open(os.path.join(target, "SHA256SUMS"), "w") as sums:
            for root, _, files in os.walk(target):
                for name in sorted(files):
                    if name == "SHA256SUMS":
                        continue
                    path = os.path.join(root, name)
                    digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
                    sums.write(f"{digest}  {os.path.relpath(path, target)}\n")


def head_of(spec: dict, relative: str) -> str:
    """Top-level directory of the tarball: repo name then tag."""
    name = spec["repo"].split("/")[1]
    return f"{name}-{spec['tag'].lstrip('v')}/"


if __name__ == "__main__":
    main()
