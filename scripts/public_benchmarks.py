#!/usr/bin/env python3
"""Measure the scancipher-rs release CLI on public crypto-misuse benchmarks.

Runs the release binary over the benchmarks fetched by
scripts/fetch-public-benchmarks.sh (CamBench_Cap, CryptoAPI-Bench,
the cryptographic CWE directories of the Juliet Test Suite for Java
and for C/C++) and computes recall and precision against each
benchmark's own labels, mapped to the scanner's detection categories
(docs/SPEC.md section 6.1). The numbers are a baseline measurement,
not a tuning signal: nothing here modifies the rules.

Measurement granularity follows each benchmark's own ground truth:

- CamBench_Cap: one labeled crypto usage per `*_meta*.yaml`
  (violation true/false, file, method, line, optional root line).
  Recall counts a violation when a finding of a mapped category sits
  on the labeled usage line or root line; a file-level recall is also
  reported. Precision counts mapped-category findings inside the
  files labeled clean, split between the corrected variants and the
  sensitivity `falsepositive` cases a line engine flags by
  construction.
- CryptoAPI-Bench: ground truth is per file (the `*Corrected.java`
  files of each misuse family are the clean variants, every other
  file of the family carries the family's misuse). Recall counts a
  bad file with at least one mapped-category finding; precision
  counts mapped-category findings inside the Corrected files.
- Juliet: ground truth is per flow variant. Each test file holds the
  bad flow (functions whose name contains `bad`, or the whole file
  when the filename carries `_bad`) and the good flows
  (`good*`). Recall counts a test file when a mapped-category
  finding sits inside one of its bad regions; precision counts
  mapped-category findings inside good regions, split by good-flow
  kind (`goodG2B` keeps the bad sink and is labeled clean by the
  taint-based ground truth, `goodB2G` keeps the bad source, plain
  `goodN` fixes both - the known pattern-vs-taint misalignment of
  Juliet, reported separately).

The scanner's quantum-risk category reports classical asymmetric
cryptography by design; benchmarks do not label it. It enters the
measurements only where a benchmark family maps to it
(CryptoAPI-Bench insecureasymmetriccrypto) and is otherwise excluded
from both recall and precision, and reported as an inventory count.

Usage:
  public_benchmarks.py [--cache DIR] [--cli PATH] [--benchmarks LIST]
                       [--report-dir DIR] [--max-list N] [--json PATH]

Exit status 0 even when recall is poor; non-zero only on operational
errors (missing benchmark, scan failure).
"""

import argparse
import json
import os
import re
import pathlib
import subprocess
import sys
from collections import defaultdict

# Scanner categories (docs/SPEC.md 6.1): broken-algorithm,
# deprecated-algorithm, short-key, weak-mode, weak-iv,
# insecure-randomness, quantum-risk, pqc-detected, hardcoded-secret,
# versioned-material.

# Benchmark family -> accepted scanner categories. An empty list means
# the benchmark labels a misuse the scanner has no category for
# (comission flaws, salts, TLS certificate validation, PBE iteration
# counts, plaintext transport): its bad files are reported as "not
# mapped" and excluded from the recall denominators.
CAMBENCH_FAMILIES = {
    "brokencrypto": ("broken-algorithm", "deprecated-algorithm"),
    "brokenhash": ("broken-algorithm",),
    "ecbmode": ("weak-mode",),
    "insecurerandom": ("insecure-randomness",),
    "pbeparameters": (),  # PBE iteration count: no scanner category
    "smallkeysize": ("short-key",),
    "staticiv": ("weak-iv",),
}

CRYPTOAPI_FAMILIES = {
    "brokencrypto": ("broken-algorithm", "deprecated-algorithm"),
    "brokenhash": ("broken-algorithm",),
    "brokenmac": ("broken-algorithm",),
    "credentialinstring": ("hardcoded-secret",),
    "dummycertvalidation": (),  # TLS certificate validation: out of scope
    "dummyhostnameverifier": (),  # TLS hostname verification: out of scope
    "ecbcrypto": ("weak-mode",),
    "http": (),  # plaintext transport: out of scope
    "impropersslsocketfactory": (),  # TLS factory: out of scope
    "insecureasymmetriccrypto": ("quantum-risk",),
    "pbeiteration": (),  # PBE iteration count: no scanner category
    "predictablecryptographickey": ("hardcoded-secret",),
    "predictablekeystorepassword": ("hardcoded-secret",),
    "predictablepbepassword": ("hardcoded-secret",),
    "predictableseeds": ("insecure-randomness",),
    "staticinitializationvector": ("weak-iv",),
    "staticsalts": (),  # salt misuse: no scanner category
    "untrustedprng": ("insecure-randomness",),
}

JULIET_CWES = {
    "CWE321": ("hardcoded-secret",),
    "CWE325": (),  # missing cryptographic step: comission flaw
    "CWE327": ("broken-algorithm", "deprecated-algorithm"),
    "CWE328": ("broken-algorithm",),
    "CWE329": ("weak-iv",),
    "CWE338": ("insecure-randomness",),
    "CWE759": (),  # unsalted hash: no scanner category
    "CWE760": (),  # predictable salt: no scanner category
}


def default_cache():
    env = os.environ.get("SCANCIPHER_BENCH_CACHE")
    if env:
        return env
    xdg = os.environ.get("XDG_CACHE_HOME")
    if not xdg:
        xdg = os.path.expanduser("~/.cache")
    return os.path.join(xdg, "scancipher-benchmarks")


class Finding:
    __slots__ = ("file", "line", "category", "rule", "algorithm")

    def __init__(self, file, line, category, rule, algorithm):
        self.file = file
        self.line = line
        self.category = category
        self.rule = rule
        self.algorithm = algorithm


def run_scan(cli, root, report_path):
    """Run the release CLI on root; exit code 1 means findings."""
    proc = subprocess.run(
        [cli, "--format", "json", "--output", str(report_path), "scan-repo", str(root)],
        capture_output=True,
        text=True,
    )
    if proc.returncode not in (0, 1):
        sys.exit(
            f"ERROR: scan of {root} failed with exit {proc.returncode}\n{proc.stderr}"
        )
    with open(report_path, encoding="utf-8") as handle:
        report = json.load(handle)
    findings = []
    for item in report["items"]:
        location = item["location"]
        if location.get("kind") != "code":
            continue
        findings.append(
            Finding(
                location["file"],
                location["line"],
                item["category"],
                item["rule_id"],
                item.get("algorithm", ""),
            )
        )
    return findings, report["files_scanned"]


def percent(matched, total):
    return (100.0 * matched / total) if total else 0.0


# --------------------------------------------------------------------------
# CamBench_Cap
# --------------------------------------------------------------------------

def parse_cambench_meta(path):
    """Parse one generated CamBench meta yaml.

    Returns (java_file, method, usage_line, root_line, violation) or
    None when the file does not label a crypto usage.
    """
    usage_file = None
    method = None
    usage_line = None
    root_line = None
    violation = None
    in_usage = False
    in_location = False
    in_root = False
    in_root_location = False
    with open(path, encoding="utf-8", errors="replace") as handle:
        for raw in handle:
            line = raw.rstrip("\n")
            if not line.startswith(" "):
                in_usage = line.startswith("crypto-usage:")
                in_location = in_root = in_root_location = False
                continue
            if not in_usage:
                continue
            stripped = line.strip()
            if line == "  violation: true":
                violation = True
            elif line == "  violation: false":
                violation = False
            elif line == "  location:":
                in_location, in_root, in_root_location = True, False, False
            elif line == "    root:":
                in_root, in_root_location, in_location = True, False, False
            elif in_root and line == "      location:":
                in_root_location = True
            elif in_location and stripped.startswith("file: "):
                usage_file = stripped[len("file: "):]
            elif in_location and stripped.startswith("method: "):
                method = stripped[len("method: "):]
            elif in_location and re.fullmatch(r"line: \d+", stripped):
                usage_line = int(stripped.split()[1])
            elif in_root_location and re.fullmatch(r"line: \d+", stripped):
                root_line = int(stripped.split()[1])
    if usage_file is None or usage_line is None or violation is None:
        return None
    return usage_file, method, usage_line, root_line, violation


def measure_cambench(cap_root, findings, max_list):
    """cap_root is the CamBench_Cap directory, the scan root."""
    src = cap_root / "src"
    entries = []
    for meta in sorted(src.rglob("*_meta*.yaml")):
        parsed = parse_cambench_meta(meta)
        if parsed is None:
            continue
        usage_file, method, usage_line, root_line, violation = parsed
        java_rel = "src/" + usage_file
        family = os.path.basename(os.path.dirname(java_rel))
        entries.append((java_rel, method, usage_line, root_line, violation, family))

    labeled_files = {entry[0] for entry in entries}
    # A file is clean only when every labeled usage in it is
    # non-violating. A few CamBench meta files cross-reference a
    # sibling case's file (a falsepositive case whose yaml points at
    # the truepositive file), so an any-violation rule is not enough
    # in either direction: the file set decides.
    bad_files = {entry[0] for entry in entries if entry[4]}
    clean_files = labeled_files - bad_files
    families = {entry[0]: entry[5] for entry in entries}

    def family_map(java_rel):
        return CAMBENCH_FAMILIES.get(families[java_rel], ())

    by_file = defaultdict(list)
    for finding in findings:
        by_file[finding.file].append(finding)

    # Recall: one labeled violation per entry. Per-category counts
    # use the file-level criterion, since the strict line criterion
    # measures line alignment rather than detection.
    matched_line = defaultdict(int)  # family -> strict matches
    matched_file = defaultdict(int)
    total_by_family = defaultdict(int)
    cat_hit = defaultdict(int)
    cat_total = defaultdict(int)
    missed = []
    for java_rel, _method, usage_line, root_line, violation, family in entries:
        if not violation:
            continue
        cats = family_map(java_rel)
        total_by_family[family] += 1
        present = {f.category for f in by_file.get(java_rel, [])}
        lines = {usage_line}
        if root_line is not None:
            lines.add(root_line)
        strict = any(
            f.category in cats and f.line in lines for f in by_file.get(java_rel, [])
        )
        whole = bool(present & set(cats))
        for cat in cats:
            cat_total[cat] += 1
            if cat in present:
                cat_hit[cat] += 1
        if strict:
            matched_line[family] += 1
        if whole:
            matched_file[family] += 1
        if not whole:
            missed.append(java_rel)

    # Precision: mapped-category findings in the clean labeled files.
    # CamBench's clean set has two kinds: the corrected variants
    # (clean code) and the sensitivity `falsepositive` cases (the
    # misuse pattern is present but the flow prevents it - a line
    # scanner flags them by construction). The split is printed so
    # the precision number can be read against both.
    fp_corrected = []
    fp_flow = []
    mapped_total = 0
    for finding in findings:
        if finding.file not in labeled_files:
            continue
        if finding.category in family_map(finding.file):
            mapped_total += 1
            if finding.file in clean_files:
                if "/falsepositive/" in finding.file:
                    fp_flow.append(finding)
                else:
                    fp_corrected.append(finding)

    quantum_findings = sum(
        1 for f in findings if f.file in labeled_files and f.category == "quantum-risk"
    )
    unlabeled = sum(1 for f in findings if f.file not in labeled_files)

    print(f"=== cambench-cap: {len(entries)} labeled usages, "
          f"{len(clean_files)} clean files ===")
    print(f"findings: {len(findings)} (mapped: {mapped_total}, "
          f"in unlabeled files: {unlabeled}, "
          f"quantum-risk inventory (not measured): {quantum_findings})")
    viol_total = sum(total_by_family.values())
    line_total = sum(matched_line.values())
    file_total = sum(matched_file.values())
    print(f"recall on labeled lines: {line_total}/{viol_total} "
          f"({percent(line_total, viol_total):.1f}%)")
    print(f"recall on labeled files: {file_total}/{viol_total} "
          f"({percent(file_total, viol_total):.1f}%)")
    precision = 100.0 - percent(len(fp_corrected) + len(fp_flow), mapped_total)
    print(f"precision (mapped findings in clean files): "
          f"{mapped_total - len(fp_corrected) - len(fp_flow)}/{mapped_total} "
          f"({precision:.1f}%)")
    print(f"  false positives in corrected variants: {len(fp_corrected)}")
    print(f"  findings in flow-sensitivity falsepositive cases "
          f"(line engine flags them by construction): {len(fp_flow)}")

    print()
    print("recall per scanner category (file level):")
    for cat in sorted(cat_total):
        print(f"  {cat:<22} {cat_hit[cat]:>3}/{cat_total[cat]:<3} "
              f"({percent(cat_hit[cat], cat_total[cat]):5.1f}%)")

    print()
    print("recall per family (line / file):")
    for family in sorted(CAMBENCH_FAMILIES):
        total = total_by_family[family]
        if not total:
            continue
        cats = ", ".join(CAMBENCH_FAMILIES[family]) or "not mapped"
        print(f"  {family:<16} {matched_line[family]:>3}/{total:<3} "
              f"({percent(matched_line[family], total):5.1f}%)  "
              f"{matched_file[family]:>3}/{total:<3} "
              f"({percent(matched_file[family], total):5.1f}%)  [{cats}]")

    print()
    print(f"missed violations ({len(missed)}):")
    for path in missed[:max_list]:
        print(f"  {path}")
    print()
    print(f"findings in clean files "
          f"({len(fp_corrected) + len(fp_flow)}):")
    for finding in (fp_corrected + fp_flow)[:max_list]:
        tag = "flow" if "/falsepositive/" in finding.file else "fix"
        print(f"  [{tag}] {finding.file}:{finding.line} "
              f"[{finding.category}] {finding.rule}")
    return {
        "expected": viol_total,
        "recall_line": round(percent(line_total, viol_total), 1),
        "recall_file": round(percent(file_total, viol_total), 1),
        "mapped_findings": mapped_total,
        "false_positives": len(fp_corrected) + len(fp_flow),
        "fp_corrected": len(fp_corrected),
        "fp_flow_sensitivity": len(fp_flow),
        "precision": round(precision, 1),
    }


# --------------------------------------------------------------------------
# CryptoAPI-Bench
# --------------------------------------------------------------------------

def measure_cryptoapi(bench_root, findings, max_list):
    """bench_root is the org/cryptoapi/bench directory, the scan root."""
    by_file = defaultdict(list)
    for finding in findings:
        by_file[finding.file].append(finding)

    bad_by_family = defaultdict(int)
    hit_by_family = defaultdict(int)
    cat_hit = defaultdict(int)
    cat_total = defaultdict(int)
    clean_files = []
    mapped_total = 0
    fp_findings = []
    for family_dir in sorted(p for p in bench_root.iterdir() if p.is_dir()):
        family = family_dir.name
        cats = CRYPTOAPI_FAMILIES.get(family, ())
        for java in sorted(family_dir.glob("*.java")):
            rel = f"{family}/{java.name}"
            is_clean = "Corrected" in java.name
            if is_clean:
                clean_files.append(rel)
                continue
            bad_by_family[family] += 1
            present = {f.category for f in by_file.get(rel, [])}
            if cats and (present & set(cats)):
                hit_by_family[family] += 1
            for cat in cats:
                cat_total[cat] += 1
                if cat in present:
                    cat_hit[cat] += 1
    for finding in findings:
        family = finding.file.split("/")[0]
        if family in CRYPTOAPI_FAMILIES and finding.category in CRYPTOAPI_FAMILIES[family]:
            mapped_total += 1
            if finding.file in clean_files:
                fp_findings.append(finding)

    print(f"=== cryptoapi-bench: {sum(bad_by_family.values())} bad files, "
          f"{len(clean_files)} corrected files ===")
    print(f"findings: {len(findings)} (mapped: {mapped_total})")
    bad_mapped = sum(
        n for family, n in bad_by_family.items() if CRYPTOAPI_FAMILIES.get(family)
    )
    hit_mapped = sum(
        n for family, n in hit_by_family.items() if CRYPTOAPI_FAMILIES.get(family)
    )
    print(f"recall on bad files of mapped families: {hit_mapped}/{bad_mapped} "
          f"({percent(hit_mapped, bad_mapped):.1f}%)")
    precision = 100.0 - percent(len(fp_findings), mapped_total)
    print(f"precision (mapped findings in corrected files): "
          f"{mapped_total - len(fp_findings)}/{mapped_total} "
          f"({precision:.1f}%)")

    print()
    print("recall per scanner category:")
    for cat in sorted(cat_total):
        print(f"  {cat:<22} {cat_hit[cat]:>3}/{cat_total[cat]:<3} "
              f"({percent(cat_hit[cat], cat_total[cat]):5.1f}%)")

    print()
    print("recall per family:")
    for family in sorted(CRYPTOAPI_FAMILIES):
        total = bad_by_family[family]
        if not total:
            continue
        cats = ", ".join(CRYPTOAPI_FAMILIES[family]) or "not mapped"
        hit = hit_by_family[family] if CRYPTOAPI_FAMILIES.get(family) else 0
        print(f"  {family:<28} {hit:>3}/{total:<3} "
              f"({percent(hit, total):5.1f}%)  [{cats}]")

    print()
    print(f"findings in corrected files ({len(fp_findings)}):")
    for finding in fp_findings[:max_list]:
        print(f"  {finding.file}:{finding.line} [{finding.category}] "
              f"{finding.rule}")
    return {
        "expected": bad_mapped,
        "recall": round(percent(hit_mapped, bad_mapped), 1),
        "mapped_findings": mapped_total,
        "false_positives": len(fp_findings),
        "precision": round(precision, 1),
    }


# --------------------------------------------------------------------------
# Juliet Test Suite
# --------------------------------------------------------------------------

def strip_code(text):
    """Blank out comments and literals so brace counting sees structure.

    Works line-oriented over a copy of the text: block comments are
    removed across lines, line comments and the contents of string
    and character literals are blanked in place. Every branch moves
    the index itself; nothing falls through to a shared increment.
    """
    out = []
    in_block = False
    for line in text.splitlines():
        chars = list(line)
        index = 0
        while index < len(chars):
            if in_block:
                if (
                    chars[index] == "*"
                    and index + 1 < len(chars)
                    and chars[index + 1] == "/"
                ):
                    chars[index : index + 2] = "  "
                    in_block = False
                    index += 2
                else:
                    chars[index] = " "
                    index += 1
                continue
            char = chars[index]
            if char == "/" and index + 1 < len(chars) and chars[index + 1] == "*":
                chars[index : index + 2] = "  "
                in_block = True
                index += 2
            elif char == "/" and index + 1 < len(chars) and chars[index + 1] == "/":
                chars[index:] = [" "] * (len(chars) - index)
                break
            elif char == '"':
                chars[index] = " "
                index += 1
                while index < len(chars):
                    if chars[index] == "\\":
                        chars[index : index + 2] = "  "
                        index += 2
                        continue
                    if chars[index] == '"':
                        chars[index] = " "
                        index += 1
                        break
                    chars[index] = " "
                    index += 1
            elif char == "'":
                end = index + 1
                if end < len(chars) and chars[end] == "\\":
                    end += 2
                else:
                    end += 1
                if end < len(chars) and chars[end] == "'":
                    end += 1
                    chars[index:end] = [" "] * (end - index)
                    index = end
                else:
                    index += 1
            else:
                index += 1
        out.append("".join(chars))
    return "\n".join(out)


def declaration_name(clean_line):
    """Return the declared function name when the line opens a body.

    Works on code-stripped lines: the identifier before the first
    parenthesis must itself start with `good` or contain `bad`, and
    the line must not close as a statement (`;`). This matches both
    languages and names like `CWE..._bad()` or `goodG2B1Source()`
    where the flaw marker sits inside a longer identifier.
    """
    if "(" not in clean_line or ";" in clean_line:
        return None
    if "{" in clean_line.split("(")[0]:
        return None
    head = clean_line.split("(")[0]
    tokens = head.replace("*", " ").split()
    if not tokens:
        return None
    name = tokens[-1]
    if not re.fullmatch(r"[A-Za-z_]\w*", name):
        return None
    lowered = name.lower()
    if lowered.startswith("good") or "bad" in lowered:
        return name
    return None


def function_regions(clean_lines):
    """Return [(name, start_line, end_line)], 1-based inclusive."""
    regions = []
    index = 0
    total = len(clean_lines)
    while index < total:
        line = clean_lines[index]
        name = declaration_name(line)
        if name is None or line.rstrip().endswith(";"):
            index += 1
            continue
        # Find the opening brace of the body, at most 4 lines below.
        open_line = index
        while open_line < min(index + 4, total) and "{" not in clean_lines[open_line]:
            open_line += 1
        if open_line >= total or "{" not in clean_lines[open_line]:
            index += 1
            continue
        depth = 0
        end = open_line
        for scan in range(open_line, total):
            depth += clean_lines[scan].count("{") - clean_lines[scan].count("}")
            if depth <= 0:
                end = scan
                break
        regions.append((name, index + 1, end + 1))
        index = end + 1
    return regions


def classify_region(name):
    lowered = name.lower()
    if lowered.startswith("good"):
        return "good"
    if "bad" in lowered:
        return "bad"
    return None


def juliet_regions(path, language):
    """Return (bad_ranges, good_ranges, good_kinds) for one test file.

    Ranges are 1-based [start, end] line intervals.
    """
    with open(path, encoding="utf-8", errors="replace") as handle:
        text = handle.read()
    clean_lines = strip_code(text).splitlines()
    basename = os.path.basename(path)
    if "_bad" in basename:
        return [(1, len(clean_lines))], [], {}
    if "_good" in basename:
        return [], [(1, len(clean_lines))], {"file-level": len(clean_lines)}
    bad, good, kinds = [], [], defaultdict(int)
    for name, start, end in function_regions(clean_lines):
        kind = classify_region(name)
        if kind == "bad":
            bad.append((start, end))
        elif kind == "good":
            good.append((start, end))
            if "G2B" in name:
                kinds["goodG2B"] += end - start + 1
            elif "B2G" in name:
                kinds["goodB2G"] += end - start + 1
            else:
                kinds["goodN"] += end - start + 1
    return bad, good, kinds


def measure_juliet(testcases_root, language, findings, max_list):
    by_file = defaultdict(list)
    for finding in findings:
        by_file[finding.file].append(finding)

    bad_files_total = defaultdict(int)  # cwe -> files with a bad region
    recalled = defaultdict(int)
    tp_findings = defaultdict(int)
    fp_findings = defaultdict(int)
    fp_kind = defaultdict(int)
    cat_hit = defaultdict(int)
    cat_total = defaultdict(int)
    outside = 0
    missed = []
    clean_juliet = []

    cwe_dirs = sorted(p for p in testcases_root.iterdir() if p.is_dir())
    for cwe_dir in cwe_dirs:
        cwe = cwe_dir.name.split("_")[0]
        for source in sorted(cwe_dir.glob("*.java" if language == "java" else "*.c")):
            if source.name in ("Main.java", "ServletMain.java"):
                continue
            rel = f"{cwe_dir.name}/{source.name}"
            bad_ranges, good_ranges, kinds = juliet_regions(source, language)
            if not bad_ranges and not good_ranges:
                continue
            cats = JULIET_CWES.get(cwe, ())
            file_findings = by_file.get(rel, [])
            if bad_ranges:
                bad_files_total[cwe] += 1
                in_bad = [f for f in file_findings if f.category in cats
                          and any(s <= f.line <= e for s, e in bad_ranges)]
                bad_categories = {f.category for f in in_bad}
                for cat in cats:
                    cat_total[cat] += 1
                    if cat in bad_categories:
                        cat_hit[cat] += 1
                if in_bad:
                    recalled[cwe] += 1
                elif cats:
                    missed.append(rel)
                tp_findings[cwe] += len(in_bad)
            for finding in file_findings:
                if finding.category in cats and any(
                    s <= finding.line <= e for s, e in good_ranges
                ):
                    fp_findings[cwe] += 1
                    if "G2B" in source.stem:
                        fp_kind["goodG2B"] += 1
                    elif "B2G" in source.stem:
                        fp_kind["goodB2G"] += 1
                    else:
                        fp_kind["goodN/file"] += 1
                    clean_juliet.append(f"{rel}:{finding.line} "
                                        f"[{finding.category}] {finding.rule}")
                elif finding.category in cats:
                    outside += 1

    name = "juliet-java" if language == "java" else "juliet-c"
    label = "java" if language == "java" else "c/c++"
    print(f"=== juliet {label}: crypto CWE test files with bad+good flows ===")
    mapped_bad = sum(n for cwe, n in bad_files_total.items() if JULIET_CWES.get(cwe))
    mapped_hit = sum(n for cwe, n in recalled.items() if JULIET_CWES.get(cwe))
    print(f"recall on bad files of mapped CWEs: {mapped_hit}/{mapped_bad} "
          f"({percent(mapped_hit, mapped_bad):.1f}%)")
    tp = sum(tp_findings.values())
    fp = sum(fp_findings.values())
    precision = percent(tp, tp + fp)
    print(f"precision (findings in bad vs good regions): "
          f"{tp}/{tp + fp} ({precision:.1f}%)")
    if fp:
        print(f"  false positives in good regions by kind: "
              + ", ".join(f"{k}={v}" for k, v in sorted(fp_kind.items())))
    print(f"  mapped findings outside any bad/good region: {outside}")

    print()
    print("recall per scanner category:")
    for cat in sorted(cat_total):
        print(f"  {cat:<22} {cat_hit[cat]:>3}/{cat_total[cat]:<3} "
              f"({percent(cat_hit[cat], cat_total[cat]):5.1f}%)")

    print()
    print("recall per CWE:")
    for cwe in sorted(JULIET_CWES):
        total = bad_files_total[cwe]
        if not total:
            continue
        cats = ", ".join(JULIET_CWES[cwe]) or "not mapped (comission/salt)"
        hit = recalled[cwe]
        print(f"  {cwe:<8} {hit:>3}/{total:<3} ({percent(hit, total):5.1f}%)  [{cats}]")

    print()
    print(f"missed bad files ({len(missed)}):")
    for path in missed[:max_list]:
        print(f"  {path}")
    print()
    print(f"findings in good regions ({len(clean_juliet)}):")
    for line_info in clean_juliet[:max_list]:
        print(f"  {line_info}")
    return {
        "expected": mapped_bad,
        "recall": round(percent(mapped_hit, mapped_bad), 1),
        "findings_in_bad_regions": tp,
        "findings_in_good_regions": fp,
        "precision": round(precision, 1),
    }


# --------------------------------------------------------------------------

BENCHMARKS = {
    "cambench": {
        "dir": ("cambench", "CamBench_Cap"),
        "measure": measure_cambench,
        "label": "cambench-cap (Apache-2.0, Java)",
    },
    "cryptoapi-bench": {
        "dir": ("cryptoapi-bench", "src", "main", "java", "org", "cryptoapi", "bench"),
        "measure": measure_cryptoapi,
        "label": "cryptoapi-bench (MIT, Java)",
    },
    "juliet-java": {
        "dir": ("juliet-java", "Java", "src", "testcases"),
        "measure": lambda root, f, m: measure_juliet(root, "java", f, m),
        "label": "juliet java 1.3 crypto CWEs (public domain)",
    },
    "juliet-c": {
        "dir": ("juliet-c", "C", "testcases"),
        "measure": lambda root, f, m: measure_juliet(root, "c", f, m),
        "label": "juliet c/c++ 1.3 crypto CWEs (public domain)",
    },
}


def main():
    parser = argparse.ArgumentParser(
        description="Measure the release CLI on public crypto-misuse benchmarks."
    )
    parser.add_argument("--cache", default=default_cache(),
                        help="benchmark cache directory "
                             "(default: as fetch-public-benchmarks.sh)")
    parser.add_argument("--cli", default=None,
                        help="path to the release scancipher-rs binary "
                             "(default: <repo>/target/release/scancipher-rs)")
    parser.add_argument("--benchmarks", default=",".join(BENCHMARKS),
                        help="comma-separated subset of: "
                             + ",".join(BENCHMARKS))
    parser.add_argument("--report-dir", default=None,
                        help="where scan reports are written "
                             "(default: <cache>/reports)")
    parser.add_argument("--max-list", type=int, default=15,
                        help="entries printed in the missed/flagged lists")
    parser.add_argument("--json", default=None,
                        help="write the summary numbers to this JSON file")
    args = parser.parse_args()

    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    cli = args.cli or os.path.join(repo_root, "target", "release", "scancipher-rs")
    if not os.path.isfile(cli):
        sys.exit(f"ERROR: release CLI not found at {cli}; "
                 "build it with: env -u LD_LIBRARY_PATH "
                 "cargo build --release -p scancipher-rs")

    bench = os.path.join(args.cache, "bench")
    report_dir = args.report_dir or os.path.join(args.cache, "reports")
    os.makedirs(report_dir, exist_ok=True)

    selected = [name.strip() for name in args.benchmarks.split(",") if name.strip()]
    unknown = [name for name in selected if name not in BENCHMARKS]
    if unknown:
        sys.exit(f"ERROR: unknown benchmark(s): {', '.join(unknown)}")

    summary = {}
    for name in selected:
        spec = BENCHMARKS[name]
        root = pathlib.Path(os.path.join(bench, *spec["dir"]))
        if not os.path.isdir(root):
            sys.exit(f"ERROR: benchmark {name} not found under {root}; "
                     "run scripts/fetch-public-benchmarks.sh first")
        print(f"scanning {name}: {root}")
        report_path = os.path.join(report_dir, f"{name}.json")
        findings, files_scanned = run_scan(cli, root, report_path)
        print()
        result = spec["measure"](root, findings, args.max_list)
        result["files_scanned"] = files_scanned
        summary[name] = result
        print()

    print("=== summary ===")
    print(f"{'benchmark':<24} {'expected':>8} {'recall':>8} {'precision':>9}")
    for name, result in summary.items():
        if "recall_line" in result:
            recall = f"{result['recall_line']}% (file: {result['recall_file']}%)"
        else:
            recall = f"{result['recall']}%"
        print(f"{BENCHMARKS[name]['label']:<24} "
              f"{result['expected']:>8} {recall:>14} {result['precision']:>8}%")

    if args.json:
        with open(args.json, "w", encoding="utf-8") as handle:
            json.dump(summary, handle, indent=2)
        print(f"\nsummary written to {args.json}")


if __name__ == "__main__":
    main()
