#!/usr/bin/env python3
"""Generate a performance corpus for scancipher-rs.

Writes `count` Python files of ~`size` bytes each under a target
directory, one file in `files_per_dir` subdirectories, so the walker
pays realistic directory traversal. A fraction of the files carries
detection triggers. Padding is repeated *code* lines, never comment
lines: comment-only padding is skipped by the comment filter and the
measurement would only exercise I/O, not the matching engine.

Usage: make_perf_corpus.py <target_dir> [count] [size] [files_per_dir]
"""

import os
import random
import sys

FILLER = """def handler_{index}(payload):
    # Ordinary code with no cryptographic content.
    items = [i * 2 for i in range(20)]
    total = sum(items)
    if payload and total > 0:
        return {{"total": total, "items": len(items)}}
    return None
"""

TRIGGER = """def weak_{index}(data):
    return hashlib.md5(data).hexdigest()
"""


def filler_lines(rng: random.Random, size: int) -> str:
    """Build ~`size` bytes of ordinary code lines."""
    body = []
    written = 0
    index = 0
    while written < size:
        line = FILLER.format(index=rng.randrange(1_000_000)).splitlines()
        for text in line:
            body.append(text)
            written += len(text) + 1
        index += 1
    return "\n".join(body) + "\n"


def main() -> None:
    target = sys.argv[1]
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 100_000
    size = int(sys.argv[3]) if len(sys.argv) > 3 else 10_000
    files_per_dir = int(sys.argv[4]) if len(sys.argv) > 4 else 500

    rng = random.Random(20261206)
    for index in range(count):
        subdirectory = os.path.join(target, f"d{index // files_per_dir}")
        os.makedirs(subdirectory, exist_ok=True)
        if index % 97 == 0:
            head = TRIGGER.format(index=index)
            body = head + filler_lines(rng, size - len(head))
        else:
            body = filler_lines(rng, size)
        with open(os.path.join(subdirectory, f"f{index}.py"), "w") as handle:
            handle.write(body)

    print(f"wrote {count} files under {target}")


if __name__ == "__main__":
    main()
