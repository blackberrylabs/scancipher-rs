#!/usr/bin/env python3
"""Re-read the sources of the algorithm reference and report changes.

Every entry of `[sources]` in crates/core/data/algorithms.toml is
fetched with a plain GET and compared with the checked-in snapshot
crates/core/data/algorithms.sources.lock.json: a SHA-256 of each
document, the set of names of the machine-readable registries
(CycloneDX, IANA), and the state of a short watch list of NIST
publication pages. The result is a Markdown report. This script never
edits algorithms.toml; it rewrites the snapshot only with
--update-lock.

What is hashed is not always the raw body at the source URL:

- an HTML page is reduced to its visible text, because markup carries
  per-request values (nonces, timestamps, obfuscated addresses);
- a github.com page is replaced by the stable equivalent: a file by
  its raw content, a repository by its README, a directory by the
  sorted list of its file names (GitHub API);
- the SSH names are read from the XML form of the IANA registry.

The run has a global deadline (--deadline, default 1200 s): the
sources not fetched by then are reported as failures.

A source that answers with a bot challenge and has no stored hash was
never compared: the report lists it to be checked by hand.

Exit codes: 0 nothing changed, 2 changes, fetch failures or sources to
check by hand in the report, 1 the comparison could not run (unreadable
table or snapshot, or no source reachable).

    python3 scripts/refresh_algorithms.py [--output FILE] [--update-lock]
        [--deadline SECONDS]

Python 3.11+, standard library only.
"""

import argparse
import csv
import datetime
import hashlib
import io
import json
import re
import sys
import threading
import time
import tomllib
import urllib.error
import urllib.request
import xml.etree.ElementTree as ElementTree
from html.parser import HTMLParser
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
REFERENCE = REPO / "crates/core/data/algorithms.toml"
LOCK = REPO / "crates/core/data/algorithms.sources.lock.json"

USER_AGENT = "scancipher-refresh"
TIMEOUT_SECONDS = 60
# Budget of the whole run; the workflow's timeout-minutes stays above it.
DEADLINE_SECONDS = 20 * 60
MAX_BYTES = 30_000_000
# GitHub refuses issue bodies above 65536 characters.
MAX_REPORT_CHARS = 60_000
MAX_ITEMS_PER_LIST = 100

# Publication pages whose appearance or new date calls for a review of
# the reference. A 404 is a state, not a failure: the document is not
# published yet.
WATCH = {
    "sp800-131a-r3-final": "https://csrc.nist.gov/pubs/sp/800/131/a/r3/final",
    "fips-206-ipd": "https://csrc.nist.gov/pubs/fips/206/ipd",
    "fips-206-final": "https://csrc.nist.gov/pubs/fips/206/final",
    "ir-8547-final": "https://csrc.nist.gov/pubs/ir/8547/final",
}

# The SSH registries that name algorithms.
SSH_REGISTRIES = (
    "Key Exchange Method Names",
    "Encryption Algorithm Names",
    "MAC Algorithm Names",
    "Public Key Algorithm Names",
)
SSH_XML = "https://www.iana.org/assignments/ssh-parameters/ssh-parameters.xml"

# CSV registries: source key -> the column holding the name.
CSV_COLUMNS = {
    "iana-jose": "Algorithm Name",
    "iana-jose-curves": "Curve Name",
    "iana-tls-groups": "Description",
    "iana-tls-signatures": "Description",
}


class FetchError(Exception):
    pass


# time.monotonic() value after which nothing more is fetched.
deadline = float("inf")


def get(url: str) -> tuple[int, str, bytes]:
    """request_url() within the global deadline. It runs in a daemon
    thread because the socket timeout bounds each read, not the whole
    transfer."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise FetchError("not fetched: the global deadline was reached")
    outcome: list = []

    def run() -> None:
        try:
            outcome.append((True, request_url(url)))
        except BaseException as error:
            outcome.append((False, error))

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(None if remaining == float("inf") else remaining)
    if not outcome:
        raise FetchError("not fetched: the global deadline was reached")
    succeeded, value = outcome[0]
    if not succeeded:
        raise value
    return value


def request_url(url: str) -> tuple[int, str, bytes]:
    """One plain GET: status, content type, body. 404 is returned, every
    other failure raises after one retry."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    for attempt in (1, 2):
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
                body = response.read(MAX_BYTES + 1)
                if len(body) > MAX_BYTES:
                    raise FetchError(f"body larger than {MAX_BYTES} bytes")
                return response.status, response.headers.get_content_type(), body
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return 404, "", b""
            failure = f"HTTP {error.code}"
        except FetchError:
            raise
        except Exception as error:  # network, TLS, cut body
            failure = f"{type(error).__name__}: {error}"
        if attempt == 1:
            time.sleep(3)
    raise FetchError(failure)


class VisibleText(HTMLParser):
    """The text a reader sees, one chunk per line."""

    SKIPPED = ("script", "style", "noscript", "template", "svg")

    def __init__(self) -> None:
        super().__init__()
        self.depth = 0
        self.chunks: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIPPED:
            self.depth += 1

    def handle_endtag(self, tag):
        if tag in self.SKIPPED and self.depth:
            self.depth -= 1

    def handle_data(self, data):
        if not self.depth and data.strip():
            self.chunks.append(" ".join(data.split()))


def visible_text(body: bytes) -> list[str]:
    parser = VisibleText()
    parser.feed(body.decode("utf-8", errors="replace"))
    parser.close()
    return parser.chunks


def fetched_url(url: str) -> str:
    """The URL actually read for a source URL."""
    match = re.fullmatch(r"https://github\.com/([^/]+)/([^/]+)(?:/(blob|tree)/([^/]+)/(.+))?", url)
    if not match:
        return url
    owner, repository, kind, ref, path = match.groups()
    if kind == "blob":
        return f"https://raw.githubusercontent.com/{owner}/{repository}/{ref}/{path}"
    if kind == "tree":
        return f"https://api.github.com/repos/{owner}/{repository}/contents/{path}?ref={ref}"
    return f"https://raw.githubusercontent.com/{owner}/{repository}/HEAD/README.md"


def document_bytes(url: str) -> bytes | None:
    """The bytes to hash for one source URL, or None when the server
    answers with a bot challenge instead of the document."""
    target = fetched_url(url)
    status, content_type, body = get(target)
    if status != 200:
        raise FetchError(f"HTTP {status}")
    if b"_Incapsula_Resource" in body and len(body) < 4096:
        return None
    if target.startswith("https://api.github.com/"):
        names = sorted(entry["name"] for entry in json.loads(body))
        return "\n".join(names).encode()
    if content_type == "text/html":
        return "\n".join(visible_text(body)).encode()
    return body


def registry_names(key: str, body: bytes) -> list[str] | None:
    """The algorithm names of a machine-readable source, None for the
    other sources."""
    names: set[str] = set()
    if key == "cyclonedx-registry":
        data = json.loads(body)
        for algorithm in data["algorithms"]:
            names.add(algorithm["family"])
            names.update(variant["pattern"] for variant in algorithm.get("variant", []))
        for group in data["ellipticCurves"]:
            names.update(curve["name"] for curve in group["curves"])
    elif key in CSV_COLUMNS:
        for row in csv.DictReader(io.StringIO(body.decode("utf-8-sig"))):
            names.add(row[CSV_COLUMNS[key]])
    elif key == "iana-ssh":
        namespace = {"i": "http://www.iana.org/assignments"}
        root = ElementTree.fromstring(body)
        for registry in root.iterfind(".//i:registry", namespace):
            if registry.findtext("i:title", namespaces=namespace) in SSH_REGISTRIES:
                for record in registry.iterfind("i:record", namespace):
                    names.add(record.findtext("i:value", default="", namespaces=namespace))
    else:
        return None
    names = {
        name.strip()
        for name in names
        if name.strip() and not re.search(r"(?i)\breserved|unassigned|private use|GREASE", name)
    }
    if not names:
        raise FetchError("no name read: the registry format changed")
    return sorted(names)


def read_source(key: str, url: str, today: str) -> dict:
    body = document_bytes(url)
    if body is None:
        return {"url": url, "status": "refused", "retrieved": today}
    entry = {"url": url, "sha256": hashlib.sha256(body).hexdigest(), "retrieved": today}
    if fetched_url(url) != url:
        entry["fetched"] = fetched_url(url)
    if key == "iana-ssh":
        status, _, body = get(SSH_XML)
        if status != 200:
            raise FetchError(f"HTTP {status} on {SSH_XML}")
        entry["names_from"] = SSH_XML
    names = registry_names(key, body)
    if names is not None:
        entry["names"] = names
    return entry


def read_watch(url: str, today: str) -> dict:
    status, _, body = get(url)
    entry = {"url": url, "http_status": status, "retrieved": today}
    if status == 200:
        chunks = visible_text(body)
        entry["title"] = chunks[0] if chunks else ""
        for label, value in zip(chunks, chunks[1:]):
            if label == "Date Published:":
                entry["published"] = value
                break
        else:
            raise FetchError("no publication date on the page: its layout changed")
    return entry


def known_spellings(table: dict) -> set[str]:
    spellings: set[str] = set()
    for row in table["algorithm"]:
        spellings.add(row["canonical"].casefold())
        for aliases in row.get("aliases", {}).values():
            spellings.update(alias.casefold() for alias in aliases)
    return spellings


def code(value: object) -> str:
    """Remote text as an inline code span: no Markdown, no mention."""
    text = "".join(c if c.isprintable() else " " for c in str(value)).replace("`", "'")
    return f"`{text[:200]}`"


def section(title: str, items: list[str]) -> str:
    if not items:
        return ""
    shown = [f"- {item}" for item in items[:MAX_ITEMS_PER_LIST]]
    if len(items) > MAX_ITEMS_PER_LIST:
        shown.append(f"- and {len(items) - MAX_ITEMS_PER_LIST} more")
    return f"## {title}\n\n" + "\n".join(shown) + "\n\n"


def refresh(table: dict, lock: dict, today: str) -> tuple[str, bool, dict]:
    """Compare the live sources with the snapshot: the report, whether
    anything is to be read, and the new snapshot."""
    spellings = known_spellings(table)
    new_names: list[str] = []
    removed_names: list[str] = []
    changed: list[str] = []
    watched: list[str] = []
    listing: list[str] = []
    failures: list[str] = []
    manual: list[str] = []
    new_lock = {"sources": {}, "watch": {}}
    reached = 0

    old_sources = lock.get("sources", {})
    for key in sorted(set(old_sources) - set(table["sources"])):
        listing.append(f"{code(key)} is in the snapshot but no longer in `[sources]`")
    for key, source in sorted(table["sources"].items()):
        url = source["url"]
        old = old_sources.get(key)
        if old is None:
            listing.append(f"{code(key)} is not in the snapshot yet")
        elif old["url"] != url:
            listing.append(f"{code(key)} moved from {code(old['url'])} to {code(url)}")
        try:
            entry = read_source(key, url, today)
        except (FetchError, ValueError, KeyError, TypeError, ElementTree.ParseError) as error:
            failures.append(f"{code(key)} {code(url)}: {code(error)}")
            if old is not None:
                new_lock["sources"][key] = old
            continue
        reached += 1
        new_lock["sources"][key] = entry
        if entry.get("status") == "refused":
            if old is not None and "sha256" in old:
                failures.append(f"{code(key)} {code(url)}: now answers with a bot challenge")
                new_lock["sources"][key] = old
            else:
                manual.append(f"{code(key)} {code(url)}")
            continue
        if old is None:
            continue
        if "sha256" not in old:
            changed.append(f"{code(key)} {code(url)}: was refused, can now be fetched")
        elif old["sha256"] != entry["sha256"]:
            changed.append(f"{code(key)} {code(url)}: content changed since {old['retrieved']}")
        before, after = set(old.get("names", [])), set(entry.get("names", []))
        if "names" in old or "names" in entry:
            for name in sorted(after - before):
                known = "already in" if name.casefold() in spellings else "absent from"
                new_names.append(f"{code(key)}: {code(name)}, {known} algorithms.toml")
            for name in sorted(before - after):
                known = "listed in" if name.casefold() in spellings else "absent from"
                removed_names.append(f"{code(key)}: {code(name)}, {known} algorithms.toml")

    for key, url in sorted(WATCH.items()):
        old = lock.get("watch", {}).get(key)
        try:
            entry = read_watch(url, today)
        except FetchError as error:
            failures.append(f"{code(key)} {code(url)}: {code(error)}")
            if old is not None:
                new_lock["watch"][key] = old
            continue
        reached += 1
        new_lock["watch"][key] = entry
        state = (entry["http_status"], entry.get("published"), entry.get("title"))
        if old is None:
            listing.append(f"watched page {code(key)} is not in the snapshot yet")
        elif (old["http_status"], old.get("published"), old.get("title")) != state:
            watched.append(
                f"{code(key)} {code(url)}: HTTP {old['http_status']} "
                f"{code(old.get('published', '-'))} is now HTTP {state[0]} {code(state[1] or '-')}"
            )

    if not reached:
        raise FetchError("no source could be fetched")

    parts = section("Check by hand: never compared, the server refuses plain GETs", manual)
    parts += (
        section("New names", new_names)
        + section("Removed names", removed_names)
        + section("NIST watch list", watched)
        + section("Changed documents", changed)
        + section("Sources and snapshot", listing)
        + section("Fetch failures", failures)
    )
    report = f"# Algorithm reference refresh, {today}\n\n"
    report += f"Reference version {code(table['version'])}. "
    if parts:
        report += (
            "Read each item, then act as in docs/algorithm-reference.md "
            '("The monthly refresh"). Nothing was edited.\n\n' + parts
        )
    else:
        report += "No change since the snapshot.\n\n"
    if len(report) > MAX_REPORT_CHARS:
        report = report[:MAX_REPORT_CHARS] + "\n\nReport truncated: run the script locally.\n"
    return report, bool(parts), new_lock


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="write the Markdown report to this file")
    parser.add_argument("--update-lock", action="store_true", help="rewrite the snapshot")
    parser.add_argument("--lock", type=Path, default=LOCK, help="snapshot file")
    parser.add_argument(
        "--deadline",
        type=float,
        default=DEADLINE_SECONDS,
        metavar="SECONDS",
        help="stop fetching after this long (default %(default)s)",
    )
    args = parser.parse_args()
    global deadline
    deadline = time.monotonic() + args.deadline

    try:
        table = tomllib.loads(REFERENCE.read_text(encoding="utf-8"))
        if args.lock.exists():
            lock = json.loads(args.lock.read_text(encoding="utf-8"))
        elif args.update_lock:
            lock = {}
        else:
            print(f"no snapshot at {args.lock}: create it with --update-lock", file=sys.stderr)
            return 1
        today = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
        report, to_read, new_lock = refresh(table, lock, today)
        if args.update_lock:
            args.lock.write_text(
                json.dumps(new_lock, indent=1, sort_keys=True) + "\n", encoding="utf-8"
            )
        if args.output:
            args.output.write_text(report, encoding="utf-8")
        else:
            sys.stdout.write(report)
    except Exception as error:
        print(f"refresh failed: {type(error).__name__}: {error}", file=sys.stderr)
        return 1
    return 2 if to_read else 0


if __name__ == "__main__":
    sys.exit(main())
