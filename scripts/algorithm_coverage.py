#!/usr/bin/env python3
"""Coverage comparison: algorithm reference table vs detection rules.

Reads `crates/core/data/algorithms.toml` and the detection rule files
under `crates/core/rules/` (the dependency inventory dependencies.toml
is excluded: it lists libraries, not detection rules) and prints two
gap lists:

1. reference-ahead: canonical algorithms or aliases present in the
   table that no rule file mentions today (case-insensitive substring
   match over the raw rule text, patterns included);
2. rules-ahead: `algorithm = "..."` values the rules carry that no
   table row covers (canonical or alias, case-insensitive substring).

Method: substring matching is an approximation, chosen on purpose -
a rule can only match a spelling if that spelling appears literally
in its pattern or metadata. The exact command is recorded in
docs/algorithm-reference.md:

    python3 scripts/algorithm_coverage.py
"""

import sys
from pathlib import Path

try:
    import tomllib
except ImportError:  # Python < 3.11
    sys.exit("algorithm_coverage.py requires Python 3.11+ (tomllib)")

REPO = Path(__file__).resolve().parent.parent
RULES_DIR = REPO / "crates" / "core" / "rules"
TABLE = REPO / "crates" / "core" / "data" / "algorithms.toml"

RULE_FILES = [
    p for p in sorted(RULES_DIR.glob("*.toml")) if p.name != "dependencies.toml"
]


def main() -> int:
    table = tomllib.loads(TABLE.read_text(encoding="utf-8"))
    algorithms = table["algorithm"]
    rule_text = "\n".join(p.read_text(encoding="utf-8") for p in RULE_FILES)
    rules_lower = rule_text.lower()

    # 1. Reference-ahead: canonicals and aliases no rule mentions.
    ahead = []
    for algo in algorithms:
        tokens = [algo["canonical"], *algo.get("aliases", {}).get("generic", [])]
        miss = [t for t in tokens if t.lower() not in rules_lower]
        if miss:
            ahead.append((algo["canonical"], miss))

    # 2. Rules-ahead: rule algorithm values no table row covers.
    covered = " ".join(
        [a["canonical"].lower() for a in algorithms]
        + [al.lower() for a in algorithms for als in a.get("aliases", {}).values() for al in als]
    )
    rules_ahead = []
    seen = set()
    for path in RULE_FILES:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line.startswith("algorithm = "):
                continue
            value = line[len("algorithm = ") :].strip('"')
            if value in seen:
                continue
            seen.add(value)
            if value.lower() not in covered:
                rules_ahead.append((path.name, value))

    print(f"Reference table: {len(algorithms)} algorithm rows")
    print(f"Rule files scanned: {len(RULE_FILES)}")
    print()
    print(f"== Reference-ahead: {len(ahead)} canonicals with uncovered tokens ==")
    for canonical, miss in ahead:
        print(f"  {canonical}: {', '.join(miss)}")
    print()
    print(f"== Rules-ahead: {len(rules_ahead)} rule algorithm values without a row ==")
    for fname, value in rules_ahead:
        print(f"  {value}  ({fname})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
