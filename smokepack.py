"""Build and independently validate small, synthetic defensive fixture bundles."""
import argparse
import difflib
import hashlib
import json
import math
import re
import urllib.request
import xml.etree.ElementTree as ET
from datetime import date, datetime, timedelta
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit, urlunsplit, urlencode
from zoneinfo import ZoneInfo
import kev_ledger as kev
from fixture_catalog import CATALOG as FIXTURE_CATALOG, CWE_MAP, DOMAINS, NAMES, coverage_plan, source_pair, vectors_for

LIMIT = 8 * 1024 * 1024
MAX_RECORDS = 6
MAX_FILES = 72
MAX_FILE = 256 * 1024
CVE = re.compile(r"\bCVE-\d{4}-\d{4,19}\b", re.I)
SOURCES = {
    "canada-cccs": ("xml", "https://www.cyber.gc.ca/api/cccs/rss/v1/get?feed=alerts_advisories&lang=en",
                    ("www.cyber.gc.ca", "cyber.gc.ca")),
    "us-cisa-kev": ("kev", "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
                    ("www.cisa.gov", "cisa.gov")),
    "us-cisa-advisories": ("xml", "https://www.cisa.gov/cybersecurity-advisories/cybersecurity-advisories.xml",
                           ("www.cisa.gov", "cisa.gov")),
    "eu-cert": ("html", "https://cert.europa.eu/publications/security-advisories/{year}",
                ("cert.europa.eu", "www.cert.europa.eu")),
    "jp-jpcert": ("xml", "https://www.jpcert.or.jp/rss/jpcert.rdf",
                  ("www.jpcert.or.jp", "jpcert.or.jp")),
    "au-acsc": ("html-au", "https://www.cyber.gov.au/alerts-and-advisories",
                 ("www.cyber.gov.au", "cyber.gov.au")),
    "global-cve-program": ("cve-delta", "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/delta.json", ("github.com",)),
    "eu-enisa-euvd": ("euvd", "https://euvdservices.enisa.europa.eu/api/lastvulnerabilities", ("euvd.enisa.europa.eu",)),
    "global-nvd": ("nvd", "https://services.nvd.nist.gov/rest/json/cves/2.0", ("nvd.nist.gov",)),
    "global-ghsa": ("ghsa", "https://api.github.com/advisories?type=reviewed&per_page=30&sort=published&direction=desc", ("github.com",)),
    "global-nvd-critical-v3": ("nvd", "https://services.nvd.nist.gov/rest/json/cves/2.0", ("nvd.nist.gov",)),
    "global-nvd-critical-v4": ("nvd", "https://services.nvd.nist.gov/rest/json/cves/2.0", ("nvd.nist.gov",)),
    "global-ghsa-critical": ("ghsa", "https://api.github.com/advisories?type=reviewed&severity=critical&is_withdrawn=false&per_page=30&sort=published&direction=desc", ("github.com",)),
    "rustsec": ("html-rust", "https://rustsec.org/advisories/", ("rustsec.org",)),
    "uk-ncsc": ("xml", "https://www.ncsc.gov.uk/api/1/services/v1/guidance-rss-feed.xml",
                 ("www.ncsc.gov.uk", "ncsc.gov.uk")),
}
CRITICAL_SOURCES = {"global-nvd-critical-v3", "global-nvd-critical-v4", "global-ghsa-critical"}
SEVERITIES = {"none", "low", "medium", "high", "critical", "unknown"}


def score_severity(score, version):
    if (version not in ("3.0", "3.1", "4.0") or type(score) not in (int, float)
            or not math.isfinite(score) or not 0 <= score <= 10):
        return "unknown", None
    label = ("none" if score == 0 else "low" if score < 4 else
             "medium" if score < 7 else "high" if score < 9 else "critical")
    return label, score


def nvd_severity(cve):
    valid = []
    for field, version in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0")):
        for metric in cve.get("metrics", {}).get(field, []):
            data = metric.get("cvssData", {})
            if data.get("version") == version:
                label, score = score_severity(data.get("baseScore"), version)
                if score is not None:
                    valid.append((score, version, label))
    if not valid:
        return ("unknown", None, "unknown")
    score, version, label = max(valid)
    return label, score, "cvss-" + version


# Reviewed toy source catalog, not implementations of actual products.
CASES = {name: (source_pair(name)[0], "return " + item[3], "return " + item[4], item[5])
         for name, item in FIXTURE_CATALOG.items()}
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


def record(link, published, ids, categories=None, severity=None):
    item = {"url": link, "published": published, "cves": sorted(set(ids))[:12]}
    if categories is not None:
        item["categories"] = sorted(set(categories))
    if severity is not None:
        item.update(severity=severity[0], severity_score=severity[1], severity_basis=severity[2])
    return item


def source_url(source, day):
    kind, template, _ = SOURCES[source]
    if kind == "nvd":
        stop = date.fromisoformat(day) - timedelta(days=1)
        start = stop - timedelta(days=6)
        params = {
            "pubStartDate": f"{start.isoformat()}T00:00:00.000",
            "pubEndDate": f"{stop.isoformat()}T23:59:59.999",
            "resultsPerPage": 30, "noRejected": "",
        }
        if source == "global-nvd-critical-v3":
            params["cvssV3Severity"] = "CRITICAL"
        elif source == "global-nvd-critical-v4":
            params["cvssV4Severity"] = "CRITICAL"
        return template + "?" + urlencode(params)
    return template.format(year=day[:4])


def coarse_categories(values):
    result = set()
    for value in values:
        if isinstance(value, str):
            match = re.fullmatch(r"CWE-(\d{1,5})", value)
            if match and int(match[1]) in CWE_MAP:
                result.add(CWE_MAP[int(match[1])])
    return sorted(result)


def nvd_records(data):
    obj = json.loads(data)
    rows = obj["vulnerabilities"]
    require(isinstance(rows, list) and len(rows) <= 30, "NVD bounded page")
    result = []
    for row in rows:
        cve = row["cve"]
        ident = cve["id"]
        require(isinstance(ident, str) and CVE.fullmatch(ident), "NVD identity")
        published = canonical_date(cve.get("published", ""))
        categories = coarse_categories(d.get("value") for w in cve.get("weaknesses", [])
                                       for d in w.get("description", []))
        result.append(record("https://nvd.nist.gov/vuln/detail/" + ident.upper(), published, [ident.upper()], categories, nvd_severity(cve)))
    return result


def cve_delta_records(data):
    obj = json.loads(data)
    new, updated = obj["new"], obj["updated"]
    require(isinstance(new, list) and isinstance(updated, list) and len(new) + len(updated) <= 1000,
            "CVE delta bound")
    result = []
    for row in new + updated:
        ident = row["cveId"]
        require(isinstance(ident, str) and CVE.fullmatch(ident), "CVE delta identity")
        raw = row.get("githubLink")
        prefix = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/"
        require(isinstance(raw, str) and raw.startswith(prefix), "CVE delta link")
        suffix = raw[len(prefix):]
        require(re.fullmatch(r"\d{4}/\d+xxx/" + re.escape(ident) + r"\.json", suffix), "CVE delta path")
        link = "https://github.com/CVEProject/cvelistV5/blob/main/cves/" + suffix
        # Delta timestamps indicate updates, not necessarily publication.
        result.append(record(link, None, [ident.upper()]))
    return result


def euvd_records(data):
    rows = json.loads(data)
    require(isinstance(rows, list) and len(rows) <= 30, "EUVD bounded response")
    result = []
    for row in rows:
        ident = row["id"]
        require(isinstance(ident, str) and re.fullmatch(r"EUVD-\d{4}-\d{1,10}", ident), "EUVD ID")
        aliases = row.get("aliases") or ""
        require(isinstance(aliases, str) and len(aliases) <= 4096, "EUVD alias bound")
        published = canonical_date(row.get("datePublished", ""))
        if published is None:
            try:
                published = datetime.strptime(row.get("datePublished", ""), "%b %d, %Y, %I:%M:%S %p").date().isoformat()
            except (TypeError, ValueError):
                published = None
        version = row.get("baseScoreVersion")
        label, score = score_severity(row.get("baseScore"), version)
        result.append(record("https://euvd.enisa.europa.eu/vulnerability/" + ident, published, CVE.findall(aliases.upper()),
                             severity=(label, score, "cvss-" + version if score is not None else "unknown")))
    return result


def ghsa_records(data):
    rows = json.loads(data)
    require(isinstance(rows, list) and len(rows) <= 30, "GHSA bounded page")
    result = []
    for row in rows:
        link = safe_link(row.get("html_url"), "https://github.com/", ("github.com",))
        ident = row.get("ghsa_id")
        require(isinstance(ident, str) and re.fullmatch(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}", ident), "GHSA identity")
        require(link == "https://github.com/advisories/" + ident, "GHSA link")
        cve = row.get("cve_id")
        ids = [cve.upper()] if isinstance(cve, str) and CVE.fullmatch(cve) else []
        categories = coarse_categories(entry.get("cwe_id") for entry in row.get("cwes", []))
        label = row.get("severity")
        label = label if isinstance(label, str) and label in SEVERITIES else "unknown"
        result.append(record(link, canonical_date(row.get("published_at", "")), ids, categories,
                             (label, None, "publisher-label" if label != "unknown" else "unknown")))
    return result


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
            "html-rust": r"/advisories/RUSTSEC-\d{4}-\d{4,6}\.html",
            "html-ca": r"/en/alerts-advisories/[a-z0-9-]*(?:av|al)\d{2}-\d{3,5}[a-z0-9-]*/?",
            "html": r"/publications/security-advisories/\d{4}-\d{3,5}/?",
        }
        pattern = patterns[self.kind]
        if link and re.fullmatch(pattern, urlsplit(link).path):
            canonical = link.rstrip("/") + ("/" if self.kind == "html" else "")
            self.records.append(record(canonical, None, []))


def parse(source, data, day, fallback=False):
    kind, template, hosts = SOURCES[source]
    url = source_url(source, day)
    if fallback:
        require(source == "canada-cccs", "unsupported fallback")
        kind, url = "html-ca", CANADA_INDEX
    require(len(data) <= LIMIT, "source byte limit")
    if kind == "xml":
        records = xml_records(data, url, hosts)
        if source == "us-cisa-advisories":
            records = [r for r in records if re.fullmatch(r"/news-events/cybersecurity-advisories/[A-Za-z0-9-]+/?", urlsplit(r["url"]).path)]
    elif kind == "kev":
        records = kev_records(data)
    elif kind == "nvd":
        records = nvd_records(data)
    elif kind == "ghsa":
        records = ghsa_records(data)
    elif kind == "cve-delta":
        records = cve_delta_records(data)
    elif kind == "euvd":
        records = euvd_records(data)
    else:
        parser = AdvisoryLinks(url, hosts, kind)
        parser.feed(data.decode("utf-8"))
        parser.close()
        records = parser.records
    if source in CRITICAL_SOURCES:
        records = [r for r in records if r.get("severity") == "critical"]
    unique = {encode(r): r for r in records}
    ordered = (list(unique.values()) if kind in ("html-au", "html-ca", "html-rust") else
               sorted(unique.values(), key=lambda r: (r.get("severity") == "critical", r["published"] or "", r["url"], r["cves"]), reverse=True))
    require(bool(ordered) or kind in ("cve-delta", "nvd", "ghsa", "euvd"), "no usable public metadata")
    return ordered[:MAX_RECORDS], len(ordered)


def collect(day):
    result = {}
    for source, (_, template, _) in SOURCES.items():
        url = source_url(source, day)
        try:
            raw = download(url)
            records, count = parse(source, raw, day)
            result[source] = {"status": "ok", "feed": url, "sha256": sha(raw),
                              "record_count": count, "records": records}
            if source == "us-cisa-kev":
                ledger = kev.normalize(raw, sha(raw))
                result[source]["kev_catalog"] = ledger
                result[source]["ledger_sha256"] = sha(kev.encode(ledger))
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


def case_files(name, day=None, plan=None):
    baseline, old, new, vectors = CASES[name]
    if day is not None:
        vectors = vectors_for(name, day, plan)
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
    status = "complete" if available == len(sources) else "partial_sources" if available else "no_sources"
    files = {}
    # All reviewed templates execute; coarse metadata changes only extra toy vector selection.
    plan = coverage_plan(day, sources)
    published_sources = {name: dict(item) for name, item in sources.items()}
    ledger = published_sources.get("us-cisa-kev", {}).pop("kev_catalog", None)
    if ledger is not None:
        risk = kev.risk_report(ledger, sources, day, CWE_MAP)
        files["kev-ledger.json"] = kev.encode(ledger)
        files["kev-risk-report.json"] = kev.encode(risk)
        require(len(files["kev-risk-report.json"]) <= kev.MAX_BYTES, "KEV risk report byte limit")
        plan["kev_priority_domains"] = risk["fixture_priority_domains"]
        plan["enhanced_domains"] = sorted(set(plan["enhanced_domains"] + risk["fixture_priority_domains"]))
    for name in NAMES:
        files.update(case_files(name, day, plan))
    files["report.json"] = encode({
        "schema": 2, "date": day, "revision": revision, "kind": "synthetic-only",
        "source_status": status, "sources": published_sources, "evaluation": "passed",
        "fixtures": list(NAMES), "coverage": plan,
        "note": "Public advisory metadata is context only. Toy diffs are not CVE fixes or production workarounds.",
    })
    files["critical-feed-report.json"] = encode({
        "schema": 1, "date": day, "source_status": status,
        "severity_counts": plan["severity_counts"], "critical_record_count": plan["critical_records"],
        "distinct_critical_cve_count": plan["distinct_critical_cves"],
        "critical_source_counts": plan["critical_source_counts"],
        "critical_priority_domains": plan["priority_domains"],
        "critical_records": [{"source": source, **r} for source, item in sorted(sources.items())
                             for r in item.get("records", []) if r.get("severity") == "critical"],
        "scope": "Bounded public metadata sample; no product-specific patches or CVE reproductions.",
    })
    files["manifest.json"] = encode({name: sha(data) for name, data in files.items()})
    return files


def validate_sources(sources, day):
    require(isinstance(sources, dict) and set(sources) in (set(SOURCES), set(SOURCES) - {"us-cisa-advisories"}), "source set")
    for source, item in sources.items():
        _, template, hosts = SOURCES[source]
        url = source_url(source, day)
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
        if source == "us-cisa-kev" and "kev_catalog" in item:
            allowed.update(("kev_catalog", "ledger_sha256"))
            ledger = kev.validate(item["kev_catalog"])
            require(item["sha256"] == ledger["source_sha256"] and item["record_count"] == ledger["count"]
                    and item["ledger_sha256"] == sha(kev.encode(ledger)), "KEV ledger identity")
            sample = [record(CATALOG, row["dateAdded"], [row["cveID"]]) for row in kev.sample(ledger, MAX_RECORDS)]
            require(item["records"] == sample, "KEV sample mismatch")
        if fallback:
            allowed.add("primary_error")
            require(error_name(item["primary_error"]), "primary error")
            url = CANADA_INDEX
        require(item["status"] == "ok" and set(item) == allowed, "source status")
        require(bool(re.fullmatch(r"[0-9a-f]{64}", item["sha256"])), "source digest")
        require(type(item["record_count"]) is int and (0 if SOURCES[source][0] in ("cve-delta", "nvd", "ghsa", "euvd") else 1) <= len(item["records"]) <= MAX_RECORDS
                and len(item["records"]) <= item["record_count"] <= 60000, "source records")
        for rec in item["records"]:
            expected_keys = {"url", "published", "cves"}
            if SOURCES[source][0] in ("nvd", "ghsa"):
                expected_keys.add("categories")
                require(isinstance(rec["categories"], list) and rec["categories"] == sorted(set(rec["categories"]))
                        and all(c in DOMAINS for c in rec["categories"]), "classification")
            kind = SOURCES[source][0]
            if kind in ("nvd", "ghsa", "euvd"):
                expected_keys.update(("severity", "severity_score", "severity_basis"))
                label, score, basis = rec["severity"], rec["severity_score"], rec["severity_basis"]
                require(label in SEVERITIES, "severity label")
                if basis == "unknown":
                    require(label == "unknown" and score is None, "unknown severity")
                elif kind == "ghsa":
                    require(basis == "publisher-label" and score is None and label != "unknown", "publisher severity")
                else:
                    require(basis in ("cvss-3.0", "cvss-3.1", "cvss-4.0")
                            and score_severity(score, basis[5:]) == (label, score)
                            and score is not None, "score severity")
                require(source not in CRITICAL_SOURCES or label == "critical", "critical-only source")
            require(set(rec) == expected_keys, "record keys")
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
        name = p.relative_to(path).as_posix()
        limit = kev.MAX_BYTES if name in ("kev-ledger.json", "kev-risk-report.json") else MAX_FILE
        require(p.is_file() and len(actual) < MAX_FILES and p.stat().st_size <= limit, "file bound")
        actual[name] = p.read_bytes()
    report = json.loads(actual["report.json"])
    day, revision = report["date"], report["revision"]
    require(date.fromisoformat(day).isoformat() == day, "archive date")
    require(bool(re.fullmatch(r"[0-9a-f]{40}|local-test", revision)), "revision")
    require(expected_revision is None or revision == expected_revision, "revision mismatch")
    sources = report["sources"]
    if "kev-ledger.json" in actual:
        require("ledger_sha256" in sources["us-cisa-kev"], "KEV ledger missing identity")
        sources["us-cisa-kev"]["kev_catalog"] = json.loads(actual["kev-ledger.json"])
    validate_sources(sources, day)
    # Reconstruct known-good files; never execute or trust code in downloaded artifacts.
    require(actual == bundle_files(day, sources, revision), "unexpected or altered files")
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
