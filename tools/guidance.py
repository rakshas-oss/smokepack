"""Read-only guidance from a locally verified Smokepack source bundle or package."""
import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import kev_ledger as kev
import smokepack
from fixture_catalog import DESCRIPTIONS, NAMES
from tools.source_review import review
from tools.cve_index import FILENAME as CVE_INDEX, MAX_INDEX_BYTES, build_index, index_bytes
from tools.llm_review import analyze, ReviewUnavailable
from tools.llm_providers import PROVIDERS, provider_name


def read_file(root, name, limit=smokepack.MAX_FILE):
    path = root / name
    if (not path.is_file() or path.is_symlink() or
            any(p.is_symlink() for p in path.parents if p != root.parent) or
            path.stat().st_size > limit):
        raise ValueError(f"invalid evidence file: {name}")
    return path.read_bytes()


def verified_source(root):
    """Reconstruct source files from reviewed templates; never run downloaded code."""
    if (root / "report.json").is_file():
        smokepack.verify(root)
        report = json.loads(read_file(root, "report.json"))
        ledger_path = root / "kev-ledger.json"
        ledger = kev.validate(kev.load(ledger_path)) if ledger_path.is_file() else None
        return report, ledger, root / "fixtures"
    # Completed package: reconstruct the original source bundle and match its manifest.
    manifest = json.loads(read_file(root, "manifest.json"))
    if not isinstance(manifest, dict) or len(manifest) > 160:
        raise ValueError("package manifest bound")
    for name, digest in manifest.items():
        if (not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_./-]+", name) or any(
                p in ("", ".", "..") for p in name.split("/")) or "\\" in name
                or not isinstance(digest, str) or not kev.DIGEST.fullmatch(digest)):
            raise ValueError("invalid package manifest entry")
        limit = (MAX_INDEX_BYTES if name == CVE_INDEX else
                 kev.MAX_BYTES if name in ("kev-ledger.json", "kev-risk-report.json") else smokepack.MAX_FILE)
        if kev.sha(read_file(root, name, limit)) != digest:
            raise ValueError("package digest mismatch")
    def included(name, limit=smokepack.MAX_FILE):
        if name not in manifest:
            raise ValueError(f"missing package evidence: {name}")
        return read_file(root, name, limit)
    report = json.loads(included("source-report.json"))
    completion = json.loads(included("completion.json"))
    source_manifest = included("source-manifest.json")
    if (report["schema"] != 2 or completion["scope"] != "synthetic-fixture-only" or
            completion["production_deployed"] is not False or
            completion["source_manifest_sha256"] != kev.sha(source_manifest)):
        raise ValueError("source identity mismatch")
    ledger = None
    if "kev-ledger.json" in manifest:
        ledger = kev.validate(json.loads(included("kev-ledger.json", kev.MAX_BYTES)))
        report["sources"]["us-cisa-kev"]["kev_catalog"] = ledger
    smokepack.validate_sources(report["sources"], report["date"])
    reconstructed = smokepack.bundle_files(report["date"], report["sources"], report["revision"])
    if (source_manifest != reconstructed["manifest.json"] or
            included("source-report.json") != reconstructed["report.json"]):
        raise ValueError("source reconstruction mismatch")
    if CVE_INDEX in manifest:
        expected = build_index(report, ledger, kev.sha(source_manifest))
        if included(CVE_INDEX, MAX_INDEX_BYTES) != index_bytes(expected):
            raise ValueError("CVE review index reconstruction mismatch")
    for name in NAMES:
        path = f"{name}/vectors.json"
        if included(path) != reconstructed[f"fixtures/{path}"]:
            raise ValueError("fixture vectors mismatch")
    return report, ledger, root


def demo(root, fixture):
    report, _, directory = verified_source(root)
    if fixture not in report["fixtures"]:
        raise ValueError("fixture unavailable")
    rows = json.loads(read_file(directory, f"{fixture}/vectors.json"))
    return {"mode": "synthetic vulnerability demonstration", "date": report["date"],
            "fixture": fixture, "description": DESCRIPTIONS[fixture],
            "baseline_failing_vectors": [row for row in rows if row["baseline"] != row["expected"]],
            "positive_controls": [row for row in rows if row["expected"]],
            "candidate_passed": all(row["workaround"] == row["expected"] for row in rows),
            "scope": "Reviewed toy predicates only; not a product-specific exploit or proof of exposure."}


def remediation(root, cve):
    if not kev.CVE_ID.fullmatch(cve):
        raise ValueError("expected canonical CVE identifier")
    report, ledger, _ = verified_source(root)
    row = next((entry for entry in ledger["vulnerabilities"] if entry["cveID"] == cve), None) if ledger else None
    matches = sorted({item["url"] for source in report["sources"].values()
                      for item in source.get("records", []) if cve in item["cves"]})
    return {"mode": "production remediation guidance", "cve": cve, "snapshot_date": report["date"],
            "kev_status": "listed" if row else "not-listed-in-snapshot" if ledger else "unavailable",
            "catalog_version": ledger["catalogVersion"] if ledger else None,
            "publisher_record": row, "sampled_publisher_references": matches,
            "official_references": ["https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                                    f"https://nvd.nist.gov/vuln/detail/{cve}"],
            "applicability": "unknown; verify installed products and versions against current vendor guidance",
            "deployment_authorized": False,
            "operator_checklist": [
                "Confirm affected product, edition, version, exposure and vendor advisory; review current guidance.",
                "Check publisher deadline and required action; escalate according to local change policy.",
                "Select an authentic vendor-supported fix or mitigation and verify its signature or published integrity digest.",
                "Assess dependencies, service interruption and backup/restore readiness; test in an isolated representative staging environment.",
                "Record approved change window, acceptance checks, monitoring and a tested vendor-supported recovery procedure.",
                "Have the authorized operator deploy according to vendor instructions; verify installed versions and service health.",
                "Record outcomes and residual risk, or invoke the approved recovery procedure if acceptance checks fail."
            ],
            "scope": "Read-only advisory context and checklist; no executable patch, target probe, deployment or CVE-specific exploit."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    d = sub.add_parser("demo")
    d.add_argument("archive", type=Path)
    d.add_argument("--fixture", choices=NAMES, required=True)
    r = sub.add_parser("remediation")
    r.add_argument("archive", type=Path)
    r.add_argument("--cve", required=True)
    source = sub.add_parser("source-review", help="Review selected local source against a CVE and optional fixed reference")
    source.add_argument("archive", type=Path)
    source.add_argument("--cve", required=True)
    source.add_argument("--source-root", type=Path, required=True)
    source.add_argument("--reference-root", type=Path)
    source.add_argument("--file", action="append", required=True, dest="files", help="Exact relative source path (repeat up to 16 times)")
    r.add_argument("--llm", choices=["metadata"], help="Opt into model-assisted advisory review")
    source.add_argument("--llm", choices=["metadata", "source"], help="Opt into model-assisted review")
    for command in (r, source):
        command.add_argument("--provider", choices=PROVIDERS, help="LLM provider (or SMOKEPACK_LLM_PROVIDER)")
        command.add_argument("--model", help="Model ID (or SMOKEPACK_LLM_MODEL)")
        command.add_argument("--base-url", help="Operator-configured compatible/Ollama API base (or SMOKEPACK_LLM_BASE_URL)")
    source.add_argument("--allow-source-upload", action="store_true", help="Explicitly permit selected source text to be sent to the chosen model server")
    args = parser.parse_args()
    llm = getattr(args, "llm", None)
    allow_upload = getattr(args, "allow_source_upload", False)
    if llm == "source" and not allow_upload:
        parser.error("--llm source requires --allow-source-upload")
    if allow_upload and llm != "source":
        parser.error("--allow-source-upload is only valid with --llm source")
    if any(getattr(args, option, None) is not None for option in ("provider", "model", "base_url")) and not llm:
        parser.error("--provider, --model and --base-url require --llm")
    try:
        if args.mode == "demo":
            result = demo(args.archive, args.fixture)
        else:
            result = remediation(args.archive, args.cve)
            captured = {} if llm == "source" else None
            if args.mode == "source-review":
                result = review(result, args.source_root, args.files, args.reference_root, capture=captured)
            if llm:
                selected = None
                try:
                    selected = provider_name(args.provider)
                    result["llm_review"] = analyze(result, llm, args.model, captured, allow_upload,
                                                   provider=selected, base_url=args.base_url)
                except ReviewUnavailable as exc:
                    result["llm_review"] = {"status": "unavailable", "provider": selected,
                                            "mode": llm, "reason": str(exc)}
                    print(json.dumps(result, indent=2, ensure_ascii=True))
                    parser.exit(1)
        print(json.dumps(result, indent=2, ensure_ascii=True))
    except (ValueError, KeyError, TypeError, OSError) as exc:
        parser.exit(1, f"Guidance unavailable: {exc}\n")


if __name__ == "__main__":
    main()
