"""Local-only context join: exact CVE claims from CycloneDX JSON and OpenVEX JSON.

No network, no product-name guessing, no automatic affected/fixed judgments.
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import kev_ledger as kev

MAX_ROWS = 30_000


def bounded_list(value):
    kev.require(isinstance(value, list) and len(value) <= MAX_ROWS, "context row bound")
    return value


def correlate(ledger, bom=None, vex=None):
    kev.validate(ledger)
    known = {row["cveID"] for row in ledger["vulnerabilities"]}
    claims = []
    if bom is not None:
        kev.require(isinstance(bom, dict) and bom.get("bomFormat") == "CycloneDX", "CycloneDX JSON required")
        for row in bounded_list(bom.get("vulnerabilities", [])):
            ident = row.get("id")
            if not isinstance(ident, str) or ident not in known:
                continue
            refs = sorted({kev.bounded_text(item["ref"], 1024) for item in bounded_list(row.get("affects", []))})
            claims.append({"cve": ident, "source": "supplied-cyclonedx-vulnerability", "component_refs": refs,
                           "applicability": "unverified-document-claim"})
    if vex is not None:
        kev.require(isinstance(vex, dict) and isinstance(vex.get("@context"), str)
                    and vex["@context"].startswith("https://openvex.dev/ns/"), "OpenVEX JSON required")
        for statement in bounded_list(vex.get("statements", [])):
            ident = statement["vulnerability"]["name"]
            if not isinstance(ident, str) or ident not in known:
                continue
            status = statement["status"]
            kev.require(status in ("not_affected", "affected", "fixed", "under_investigation"), "VEX status")
            products = sorted({kev.bounded_text(product["@id"], 1024) for product in bounded_list(statement["products"])})
            claims.append({"cve": ident, "source": "supplied-openvex", "products": products,
                           "claimed_status": status, "applicability": "unverified-document-claim"})
    kev.require(len(claims) <= MAX_ROWS, "context claim bound")
    result = {"schema": 1, "known_exploited_matches": len({row["cve"] for row in claims}),
              "claims": sorted(claims, key=lambda row: kev.encode(row)),
              "scope": "Local exact-CVE correlation only; supplied document claims are unverified, omissions do not imply safety."}
    kev.require(len(kev.encode(result)) <= kev.MAX_BYTES, "context output bound")
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("ledger", type=Path)
    p.add_argument("--cyclonedx", type=Path)
    p.add_argument("--openvex", type=Path)
    a = p.parse_args()
    kev.require(a.cyclonedx is not None or a.openvex is not None, "provide local context")
    result = correlate(kev.load(a.ledger), kev.load(a.cyclonedx) if a.cyclonedx else None,
                       kev.load(a.openvex) if a.openvex else None)
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
