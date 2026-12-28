"""Build and independently validate small, synthetic defensive fixture bundles."""
import argparse
import difflib
import hashlib
import json
import re
import urllib.request
import xml.etree.ElementTree as ET
from datetime import date, datetime
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit, urlunsplit
from zoneinfo import ZoneInfo

LIMIT = 8 * 1024 * 1024
MAX_RECORDS = 6
MAX_FILES = 32
MAX_FILE = 256 * 1024
CVE = re.compile(r"\bCVE-\d{4}-\d{4,10}\b", re.I)
SOURCES = {
    "canada-cccs": ("xml", "https://www.cyber.gc.ca/api/cccs/rss/v1/get?feed=alerts_advisories&lang=en",
                    ("www.cyber.gc.ca", "cyber.gc.ca")),
    "us-cisa-kev": ("kev", "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
                    ("www.cisa.gov", "cisa.gov")),
    "eu-cert": ("html", "https://cert.europa.eu/publications/security-advisories/{year}",
                ("cert.europa.eu", "www.cert.europa.eu")),
    "jp-jpcert": ("xml", "https://www.jpcert.or.jp/rss/jpcert.rdf",
                  ("www.jpcert.or.jp", "jpcert.or.jp")),
    "au-acsc": ("html-au", "https://www.cyber.gov.au/alerts-and-advisories",
                 ("www.cyber.gov.au", "cyber.gov.au")),
    "uk-ncsc": ("xml", "https://www.ncsc.gov.uk/api/1/services/v1/guidance-rss-feed.xml",
                 ("www.ncsc.gov.uk", "ncsc.gov.uk")),
}
# These are instructor-authored toy programs, not implementations of any actual product.
CASES = {
    "resource-budget": (
        "def evaluate(used, added, cap):\n    return used >= 0 and added >= 0\n",
        "return used >= 0 and added >= 0",
        "return used >= 0 and added >= 0 and used + added <= cap",
        [([2, 3, 5], True), ([0, 0, 0], True), ([3, 4, 5], False), ([-1, 1, 5], False)]),
    "label-consistency": (
        "def evaluate(requested, approved, enabled):\n    return enabled\n",
        "return enabled",
        "return enabled and requested == approved",
        [(["blue", "blue", True], True), (["blue", "green", True], False),
         (["blue", "blue", False], False)]),
    "generation-order": (
        "def evaluate(incoming, current):\n    return incoming >= 0\n",
        "return incoming >= 0",
        "return incoming >= 0 and incoming > current",
        [([8, 7], True), ([7, 7], False), ([6, 7], False), ([-1, 7], False)]),
    "value-range": (
        "def evaluate(value, minimum, maximum):\n    return value >= minimum\n",
        "return value >= minimum",
        "return minimum <= value <= maximum",
        [([5, 0, 10], True), ([10, 0, 10], True), ([11, 0, 10], False), ([-1, 0, 10], False)]),
}
CATALOG = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
CANADA_INDEX = "https://www.cyber.gc.ca/en/alerts-advisories"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode()


def canonical_date(value):
    try:
        value = value.strip()[:128]
        if re.match(r"^\d{4}-\d{2}-\d{2}", value):
            return date.fromisoformat(value[:10]).isoformat()
        return parsedate_to_datetime(value).date().isoformat()
    except (TypeError, ValueError, OverflowError):
        return None


def safe_link(value, base, hosts):
    if not isinstance(value, str) or not value or len(value) > 1024:
        return None
    try:
        parsed = urlsplit(urljoin(base, value.strip()))
        if (parsed.scheme != "https" or parsed.netloc not in hosts
                or not re.fullmatch(r"/[A-Za-z0-9._~/%+\-]*", parsed.path)
                or ".." in parsed.path.split("/")):
            return None
        return urlunsplit(("https", parsed.netloc, parsed.path, "", ""))
    except ValueError:
        return None


def record(link, published, ids):
    return {"url": link, "published": published, "cves": sorted(set(ids))[:12]}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def download(url):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    req = urllib.request.Request(url, headers={"User-Agent": "Smokepack-public-fixture-archive/1"})
    with opener.open(req, timeout=15) as response:
        data = response.read(LIMIT + 1)
        require(len(data) <= LIMIT, "source byte limit")
        return data


def xml_records(data, url, hosts):
    require(not re.search(rb"<!\s*(DOCTYPE|ENTITY)", data.replace(b"\x00", b""), re.I), "DTD forbidden")
    # Decode explicitly so XML encodings cannot bypass the ASCII markup gate.
    root = ET.fromstring(data.decode("utf-8-sig"))
    stack = [(root, 1)]
    records = []
    nodes = 0
    while stack:
        element, depth = stack.pop()
        nodes += 1
        require(nodes <= 60000 and depth <= 40, "XML structure limit")
        stack.extend((child, depth + 1) for child in reversed(list(element)))
        if element.tag.rsplit("}", 1)[-1] not in ("item", "entry"):
            continue
        fields = {}
        for child in element:
            key = child.tag.rsplit("}", 1)[-1]
            if key == "link" and child.get("rel", "alternate") == "alternate":
                fields["link"] = child.get("href") or (child.text or "")
            elif key in ("title", "pubDate", "published", "updated", "date"):
                fields[key] = (child.text or "")[:512]
        link = safe_link(fields.get("link"), url, hosts)
        if link:
            published = canonical_date(next((fields[k] for k in ("published", "pubDate", "date", "updated")
                                            if fields.get(k)), ""))
            records.append(record(link, published, CVE.findall(fields.get("title", "").upper())))
    return records


def kev_records(data):
    obj = json.loads(data)
    entries = obj["vulnerabilities"]
    require(isinstance(entries, list) and len(entries) <= 30000 and obj["count"] == len(entries), "KEV schema")
    records = []
    for entry in entries:
        cve = entry["cveID"]
        added = canonical_date(entry["dateAdded"])
        require(isinstance(cve, str) and CVE.fullmatch(cve) and added, "KEV record")
        records.append(record(CATALOG, added, [cve.upper()]))
    return records


class AdvisoryLinks(HTMLParser):
    def __init__(self, url, hosts, kind):
        super().__init__(convert_charrefs=True)
        self.url, self.hosts, self.kind, self.records = url, hosts, kind, []

    def handle_starttag(self, tag, attrs):
        if tag != "a":
            return
        link = safe_link(dict(attrs).get("href"), self.url, self.hosts)
        patterns = {
            "html-au": r"/(?:alert|advisory)/[a-z0-9-]+/?",
            "html-ca": r"/en/alerts-advisories/[a-z0-9-]*(?:av|al)\d{2}-\d{3,5}[a-z0-9-]*/?",
            "html": r"/publications/security-advisories/\d{4}-\d{3,5}/?",
        }
        pattern = patterns[self.kind]
        if link and re.fullmatch(pattern, urlsplit(link).path):
            canonical = link.rstrip("/") + ("/" if self.kind == "html" else "")
            self.records.append(record(canonical, None, []))


def parse(source, data, day, fallback=False):
    kind, template, hosts = SOURCES[source]
    url = template.format(year=day[:4])
    if fallback:
        require(source == "canada-cccs", "unsupported fallback")
        kind, url = "html-ca", CANADA_INDEX
    require(len(data) <= LIMIT, "source byte limit")
    if kind == "xml":
        records = xml_records(data, url, hosts)
    elif kind == "kev":
        records = kev_records(data)
    else:
        parser = AdvisoryLinks(url, hosts, kind)
        parser.feed(data.decode("utf-8"))
        parser.close()
        records = parser.records
    unique = {encode(r): r for r in records}
    ordered = (list(unique.values()) if kind in ("html-au", "html-ca") else
               sorted(unique.values(), key=lambda r: (r["published"] or "", r["url"], r["cves"]), reverse=True))
    require(bool(ordered), "no usable public metadata")
    return ordered[:MAX_RECORDS], len(ordered)


def collect(day):
    result = {}
    for source, (_, template, _) in SOURCES.items():
        url = template.format(year=day[:4])
        try:
            raw = download(url)
            records, count = parse(source, raw, day)
            result[source] = {"status": "ok", "feed": url, "sha256": sha(raw),
                              "record_count": count, "records": records}
        except Exception as exc:
            # No untrusted exception text, payloads, or request headers in public output.
            primary_error = type(exc).__name__
            result[source] = {"status": "unavailable", "feed": url, "error": primary_error}
            if source == "canada-cccs":
                try:
                    raw = download(CANADA_INDEX)
                    records, count = parse(source, raw, day, fallback=True)
                    result[source] = {"status": "ok", "feed": CANADA_INDEX, "sha256": sha(raw),
                                      "record_count": count, "records": records, "primary_error": primary_error}
                except Exception as fallback_error:
                    result[source]["fallback_error"] = type(fallback_error).__name__
    return result


def case_files(name):
    baseline, old, new, vectors = CASES[name]
    require(baseline.count(old) == 1, "workaround anchor")
    candidate = baseline.replace(old, new, 1)
    # Only constant, repository-owned fixture source is ever executed.
    def run(source):
        scope = {"__builtins__": {}}
        exec(compile(source, "<trusted-toy-fixture>", "exec"), scope)
        return [scope["evaluate"](*args) for args, _ in vectors]
    previous, updated = run(baseline), run(candidate)
    evidence = [{"args": args, "expected": expected, "baseline": before, "workaround": after}
                for (args, expected), before, after in zip(vectors, previous, updated)]
    require(any(row["baseline"] != row["expected"] for row in evidence), "baseline lacks regression")
    require(all(row["baseline"] is True for row in evidence if row["expected"]), "positive control failed")
    require(all(row["workaround"] is row["expected"] for row in evidence), "candidate failed")
    diff = "".join(difflib.unified_diff(baseline.splitlines(True), candidate.splitlines(True),
                                         "a/toy.py", "b/toy.py"))
    prefix = f"fixtures/{name}/"
    return {prefix + "baseline.py.txt": baseline.encode(), prefix + "workaround.py.txt": candidate.encode(),
            prefix + "candidate.diff": diff.encode(), prefix + "vectors.json": encode(evidence)}


def bundle_files(day, sources, revision):
    available = sum(s["status"] == "ok" for s in sources.values())
    status = "complete" if available == len(SOURCES) else "partial_sources" if available else "no_sources"
    files = {}
    # Source collection and toy fixture generation are intentionally independent.
    for name in CASES:
        files.update(case_files(name))
    files["report.json"] = encode({
        "schema": 1, "date": day, "revision": revision, "kind": "synthetic-only",
        "source_status": status, "sources": sources, "evaluation": "passed",
        "fixtures": sorted(CASES),
        "note": "Public advisory metadata is context only. Toy diffs are not CVE fixes or production workarounds.",
    })
    files["manifest.json"] = encode({name: sha(data) for name, data in files.items()})
    return files


def validate_sources(sources, day):
    require(isinstance(sources, dict) and set(sources) == set(SOURCES), "source set")
    for source, item in sources.items():
        _, template, hosts = SOURCES[source]
        url = template.format(year=day[:4])
        def error_name(value):
            return isinstance(value, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9]{0,63}", value)
        fallback = source == "canada-cccs" and item["feed"] == CANADA_INDEX
        require(item["feed"] == url or fallback, "feed")
        if item["status"] == "unavailable":
            allowed = {"status", "feed", "error"}
            if source == "canada-cccs" and "fallback_error" in item:
                allowed.add("fallback_error")
                require(error_name(item["fallback_error"]), "fallback error")
            require(not fallback and set(item) == allowed and error_name(item["error"]), "source error")
            continue
        allowed = {"status", "feed", "sha256", "record_count", "records"}
        if fallback:
            allowed.add("primary_error")
            require(error_name(item["primary_error"]), "primary error")
            url = CANADA_INDEX
        require(item["status"] == "ok" and set(item) == allowed, "source status")
        require(bool(re.fullmatch(r"[0-9a-f]{64}", item["sha256"])), "source digest")
        require(type(item["record_count"]) is int and 1 <= len(item["records"]) <= MAX_RECORDS
                and len(item["records"]) <= item["record_count"] <= 60000, "source records")
        for rec in item["records"]:
            require(set(rec) == {"url", "published", "cves"}, "record keys")
            require(safe_link(rec["url"], url, hosts) == rec["url"], "record link")
            require(rec["published"] is None or canonical_date(rec["published"]) == rec["published"], "record date")
            require(isinstance(rec["cves"], list) and len(rec["cves"]) <= 12
                    and all(isinstance(c, str) and CVE.fullmatch(c) for c in rec["cves"]), "record CVEs")


def write_bundle(path, day, sources, revision):
    require(date.fromisoformat(day).isoformat() == day, "archive date")
    require(bool(re.fullmatch(r"[0-9a-f]{40}|local-test", revision)), "revision")
    validate_sources(sources, day)
    files = bundle_files(day, sources, revision)
    path.mkdir(parents=True, exist_ok=False)
    for name, data in files.items():
        target = path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)


def verify(path, expected_revision=None):
    require(path.is_dir() and not path.is_symlink(), "bundle directory")
    actual = {}
    for p in path.rglob("*"):
        require(not p.is_symlink(), "symlink")
        if p.is_dir():
            continue
        require(p.is_file() and len(actual) < MAX_FILES and p.stat().st_size <= MAX_FILE, "file bound")
        actual[p.relative_to(path).as_posix()] = p.read_bytes()
    report = json.loads(actual["report.json"])
    day, revision = report["date"], report["revision"]
    require(date.fromisoformat(day).isoformat() == day, "archive date")
    require(bool(re.fullmatch(r"[0-9a-f]{40}|local-test", revision)), "revision")
    require(expected_revision is None or revision == expected_revision, "revision mismatch")
    validate_sources(report["sources"], day)
    # Reconstruct known-good files; never execute or trust code in downloaded artifacts.
    require(actual == bundle_files(day, report["sources"], revision), "unexpected or altered files")
    return day


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("build")
    build.add_argument("path", type=Path)
    build.add_argument("--revision", required=True)
    check = sub.add_parser("verify")
    check.add_argument("path", type=Path)
    check.add_argument("--revision")
    args = parser.parse_args()
    if args.command == "build":
        day = datetime.now(ZoneInfo("America/Toronto")).date().isoformat()
        write_bundle(args.path, day, collect(day), args.revision)
        print(verify(args.path, args.revision))
    else:
        print(verify(args.path, args.revision))


if __name__ == "__main__":
    main()
