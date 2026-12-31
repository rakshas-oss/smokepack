"""Build a bounded, CVE-specific review queue from verified public metadata.

An advisory identifies a review task, not an affected local product or a patch.
"""
import kev_ledger as kev
from fixture_catalog import CWE_MAP, DOMAIN, NAMES

FILENAME = "cve-index.json"
MAX_INDEX_BYTES = 32 * 1024 * 1024


def build_index(report, ledger, source_manifest_sha256):
    """Input must be a verified source report and validated optional full KEV ledger."""
    kev.require(kev.DIGEST.fullmatch(source_manifest_sha256), "source manifest digest")
    cases = {}

    def case(cve):
        kev.require(kev.CVE_ID.fullmatch(cve), "invalid CVE identity")
        return cases.setdefault(cve, {"observations": [], "domains": [], "kev": None})

    for publisher, source in sorted(report["sources"].items()):
        for record in source.get("records", []):
            for cve in sorted(set(record["cves"])):
                row = case(cve)
                row["observations"].append({
                    "source": publisher, "url": record["url"], "published": record["published"],
                    "severity": record.get("severity", "unknown"),
                    "severity_score": record.get("severity_score"),
                    "severity_basis": record.get("severity_basis", "unknown"),
                })
                row["domains"].extend(record.get("categories", []))

    if ledger is not None:
        for entry in ledger["vulnerabilities"]:
            row = case(entry["cveID"])
            row["kev"] = {"date_added": entry["dateAdded"], "due_date": entry["dueDate"],
                          "local_review_tier": kev.review_tier(entry, report["date"])}
            row["domains"].extend(CWE_MAP[int(cwe[4:])] for cwe in entry["cwes"]
                                  if int(cwe[4:]) in CWE_MAP)

    kev.require(len(cases) <= kev.MAX_ENTRIES + 15 * 6 * 12, "CVE index count bound")
    for row in cases.values():
        row["domains"] = sorted(set(row["domains"]))
        row["related_synthetic_fixtures"] = [name for name in NAMES if DOMAIN[name] in row["domains"]]
        row["observations"] = sorted(row["observations"], key=kev.encode)
        row["critical_observed"] = any(obs["severity"] == "critical" for obs in row["observations"])
        row["applicability"] = "not-determined"
        row["source_patch_status"] = "requires-reviewed-source"
    return {
        "schema": 1, "date": report["date"], "generator_revision": report["revision"],
        "source_manifest_sha256": source_manifest_sha256,
        "source_status": report["source_status"],
        "kev_status": "validated" if ledger is not None else "unavailable",
        "source_availability": {name: item["status"] for name, item in sorted(report["sources"].items())},
        "counts": {
            "distinct_cves": len(cases),
            "critical_observed": sum(row["critical_observed"] for row in cases.values()),
            "known_exploited": sum(row["kev"] is not None for row in cases.values()),
        },
        "cases": dict(sorted(cases.items())),
        "scope": "Public review tasks only. Synthetic links are category context, not CVE regressions. "
                 "No local asset applicability, product patch, or deployment is asserted.",
    }


def index_bytes(index):
    raw = kev.encode(index)
    kev.require(len(raw) <= MAX_INDEX_BYTES, "CVE index bytes")
    return raw
