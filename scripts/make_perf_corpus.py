#!/usr/bin/env python3
"""Generate a performance corpus for scancipher-rs.

Writes `count` Python files of ~`size` bytes each under a target
directory, one file in `files_per_dir` subdirectories, so the walker
pays realistic directory traversal. A fraction of the files carries
detection triggers so matching costs are not zero.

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
            body = TRIGGER.format(index=index)
        else:
            body = FILLER.format(index=index)
        # Pad to the requested size with comment lines.
        padding = size - len(body)
        if padding > 0:
            body += "# " + "x" * (padding - 3) + "\n"
        with open(os.path.join(subdirectory, f"f{index}.py"), "w") as handle:
            handle.write(body)

    print(f"wrote {count} files under {target}")


if __name__ == "__main__":
    main()
