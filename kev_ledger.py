"""Bounded CISA KEV metadata; never turns an advisory into executable input."""
import argparse
import hashlib
import json
import re
from collections import Counter
from datetime import date, datetime
from pathlib import Path

MAX_ENTRIES = 30_000
MAX_BYTES = 16 * 1024 * 1024
CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
CWE_ID = re.compile(r"CWE-[0-9]{1,10}")
DIGEST = re.compile(r"[0-9a-f]{64}")
FIELDS = ("cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded",
          "requiredAction", "dueDate", "knownRansomwareCampaignUse", "forensicTriage", "cwes")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def encode(data):
    return (json.dumps(data, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n").encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def exact_date(value):
    require(isinstance(value, str) and date.fromisoformat(value).isoformat() == value, "KEV date")
    return value


def bounded_text(value, limit):
    require(isinstance(value, str) and 0 < len(value) <= limit
            and not any((ord(c) < 32 and c not in "\r\n\t") or ord(c) == 127 for c in value), "KEV text")
    return value


def normalized_entry(entry):
    require(isinstance(entry, dict), "KEV entry")
    ident = entry["cveID"]
    require(isinstance(ident, str) and CVE_ID.fullmatch(ident), "KEV CVE identity")
    added, due = exact_date(entry["dateAdded"]), exact_date(entry["dueDate"])
    require(added <= due, "KEV deadline")
    ransom = entry.get("knownRansomwareCampaignUse")
    triage = entry.get("forensicTriage")
    require(ransom in (None, "Known", "Unknown") and triage in (None, "Yes", "No"), "KEV flags")
    cwes = entry.get("cwes", [])
    require(isinstance(cwes, list) and len(cwes) <= 64
            and all(isinstance(cwe, str) and CWE_ID.fullmatch(cwe) for cwe in cwes), "KEV CWE list")
    return {"cveID": ident, "dateAdded": added, "dueDate": due,
            "vendorProject": bounded_text(entry["vendorProject"], 256),
            "product": bounded_text(entry["product"], 512),
            "vulnerabilityName": bounded_text(entry["vulnerabilityName"], 1024),
            "requiredAction": bounded_text(entry["requiredAction"], 4096),
            "knownRansomwareCampaignUse": ransom, "forensicTriage": triage,
            "cwes": sorted(set(cwes))}


def normalize(raw, source_sha256):
    """Keep all validated normalized records, not descriptions, notes or executable content."""
    obj = json.loads(raw)
    require(isinstance(obj, dict), "KEV object")
    version = bounded_text(obj["catalogVersion"], 128)
    released = bounded_text(obj["dateReleased"], 64)
    timestamp = datetime.fromisoformat(released.replace("Z", "+00:00"))
    require(timestamp.tzinfo is not None, "KEV release timezone")
    entries = obj["vulnerabilities"]
    require(isinstance(entries, list) and type(obj["count"]) is int
            and 0 < len(entries) == obj["count"] <= MAX_ENTRIES, "KEV count")
    rows = [normalized_entry(row) for row in entries]
    require(len({row["cveID"] for row in rows}) == len(rows), "duplicate KEV CVE")
    require(isinstance(source_sha256, str) and DIGEST.fullmatch(source_sha256), "KEV source digest")
    ledger = {"schema": 1, "catalogVersion": version, "dateReleased": released, "count": len(rows),
              "source_sha256": source_sha256, "vulnerabilities": sorted(rows, key=lambda row: row["cveID"])}
    require(len(encode(ledger)) <= MAX_BYTES, "KEV ledger bytes")
    return ledger


def validate(ledger):
    require(isinstance(ledger, dict), "KEV ledger")
    require(normalize(encode(ledger), ledger["source_sha256"]) == ledger, "noncanonical KEV ledger")
    return ledger


def sample(ledger, limit=6):
    return sorted(ledger["vulnerabilities"], key=lambda row: (row["dateAdded"], row["cveID"]), reverse=True)[:limit]


def review_tier(row, day):
    """Local review ordering only; neither CISA SSVC nor a determination of asset exposure."""
    remaining = (date.fromisoformat(row["dueDate"]) - date.fromisoformat(day)).days
    if remaining <= 7 or row["forensicTriage"] == "Yes" or row["knownRansomwareCampaignUse"] == "Known":
        return "urgent-review"
    return "known-exploited-review"


def risk_report(ledger, sources, day, cwe_map):
    """Join bounded publisher observations by exact CVE ID, without inferring missing severity."""
    matches = {}
    for publisher, item in sorted(sources.items()):
        if publisher == "us-cisa-kev":
            continue
        for row in item.get("records", []):
            for ident in row["cves"]:
                matches.setdefault(ident, []).append({"source": publisher, "severity": row.get("severity", "unknown"),
                    "severity_score": row.get("severity_score"), "severity_basis": row.get("severity_basis", "unknown"),
                    "categories": row.get("categories", [])})
    counts, deadlines, ransomware, forensic, domains = (Counter() for _ in range(5))
    recent = {row["cveID"] for row in sample(ledger)}
    enriched = []
    mapped = 0
    for row in ledger["vulnerabilities"]:
        ident = row["cveID"]
        tier = review_tier(row, day)
        counts[tier] += 1
        days = (date.fromisoformat(row["dueDate"]) - date.fromisoformat(day)).days
        deadlines["past_due" if days < 0 else "due_within_7_days" if days <= 7 else "later"] += 1
        ransomware[row["knownRansomwareCampaignUse"] or "not-reported"] += 1
        forensic[row["forensicTriage"] or "not-reported"] += 1
        sources_for_cve = matches.get(ident, [])
        categories = {cwe_map[int(cwe[4:])] for cwe in row["cwes"] if int(cwe[4:]) in cwe_map}
        categories.update(category for observation in sources_for_cve for category in observation["categories"])
        mapped += bool(categories)
        # Only the fixed newest sample or bounded cross-publisher matches can drive extra toy vectors.
        if ident in recent or sources_for_cve:
            for category in categories:
                domains[category] += 1
            enriched.append({"cve": ident, "known_exploitation": True, "local_review_tier": tier,
                             "due_date": row["dueDate"], "categories": sorted(categories),
                             "asset_applicability": "unknown", "severity_observations": sources_for_cve})
    return {"schema": 1, "as_of": day, "catalog_version": ledger["catalogVersion"],
            "catalog_released": ledger["dateReleased"], "source_sha256": ledger["source_sha256"],
            "catalog_count": ledger["count"], "retained_count": len(ledger["vulnerabilities"]),
            "matched_sampled_cves": sum(bool(row["severity_observations"]) for row in enriched),
            "mapped_catalog_cves": mapped, "unmapped_catalog_cves": ledger["count"] - mapped,
            "deadline_counts": dict(deadlines), "ransomware_counts": dict(ransomware),
            "forensic_triage_counts": dict(forensic), "local_review_counts": dict(counts),
            "fixture_priority_domains": sorted(domains, key=lambda d: (-domains[d], d)),
            "prioritized_observations": sorted(enriched, key=lambda row: (row["local_review_tier"] != "urgent-review",
                                                                        row["due_date"], row["cve"])),
            "scope": "Publisher metadata and local review priority only; no asset assessment, CISA SSVC decision, or remediation claim."}


def delta(previous, current):
    """Compare complete snapshots by stable CVE ID. Never infer removals from a failed fetch."""
    validate(current)
    if previous is None:
        return {"schema": 1, "status": "initial", "previous_sha256": None, "current_sha256": sha(encode(current)),
                "added": [], "updated": [], "removed": []}
    validate(previous)
    if datetime.fromisoformat(current["dateReleased"].replace("Z", "+00:00")) < datetime.fromisoformat(previous["dateReleased"].replace("Z", "+00:00")):
        return {"schema": 1, "status": "stale", "previous_sha256": sha(encode(previous)),
                "current_sha256": sha(encode(current)), "added": [], "updated": [], "removed": []}
    before = {row["cveID"]: row for row in previous["vulnerabilities"]}
    after = {row["cveID"]: row for row in current["vulnerabilities"]}
    return {"schema": 1, "status": "compared", "previous_sha256": sha(encode(previous)),
            "current_sha256": sha(encode(current)), "previous_version": previous["catalogVersion"],
            "current_version": current["catalogVersion"], "added": sorted(after.keys() - before.keys()),
            "removed": sorted(before.keys() - after.keys()),
            "updated": sorted(ident for ident in before.keys() & after.keys() if before[ident] != after[ident])}


def load(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= MAX_BYTES, "invalid KEV file")
    return json.loads(path.read_bytes())


def archive_delta(history, package_path, current_path, output, day, run, attempt):
    require(re.fullmatch(r"fixtures/(?:_runs/)?\d{4}-\d{2}-\d{2}(?:/[0-9]+-[0-9]+)?", package_path), "package path")
    require(exact_date(day) == day and re.fullmatch(r"[0-9]{1,24}", run) and re.fullmatch(r"[0-9]{1,8}", attempt), "run identity")
    require(package_path in (f"fixtures/{day}", f"fixtures/_runs/{day}/{run}-{attempt}"), "KEV package identity")
    root = history / "kev"
    require(not any(p.is_symlink() for p in (root, root / "_runs", root / "_runs" / day)), "KEV archive symlink")
    pointer = root / "LATEST.json"
    previous = None
    if pointer.exists() or pointer.is_symlink():
        item = load(pointer)
        old_path = item["path"]
        require(re.fullmatch(r"fixtures/(?:_runs/)?\d{4}-\d{2}-\d{2}(?:/[0-9]+-[0-9]+)?/kev-ledger.json", old_path), "prior KEV path")
        prior = history / old_path
        require(prior.resolve().is_relative_to(history.resolve()), "prior KEV path")
        previous = load(prior)
        require(sha(encode(previous)) == item["sha256"], "prior KEV identity")
    current = load(current_path)
    result = delta(previous, current)
    dest = root / "_runs" / day / f"{run}-{attempt}"
    if dest.exists() or dest.is_symlink():
        raise ValueError("KEV run already archived")
    dest.mkdir(parents=True)
    (dest / "delta.json").write_bytes(encode(result))
    if result["status"] == "stale":
        # Archive the stale observation, but preserve the last good pointer.
        output.write_bytes(encode(item))
    else:
        output.write_bytes(encode({"path": package_path + "/kev-ledger.json", "sha256": sha(encode(current)),
                                   "delta": (dest / "delta.json").relative_to(history).as_posix()}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Compare verified KEV archive snapshots")
    parser.add_argument("history", type=Path)
    parser.add_argument("package_path")
    parser.add_argument("current", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("day")
    parser.add_argument("run")
    parser.add_argument("attempt")
    args = parser.parse_args()
    archive_delta(args.history, args.package_path, args.current, args.output, args.day, args.run, args.attempt)
