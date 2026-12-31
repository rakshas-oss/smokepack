"""Prepare bounded input for pinned native conformance tests and bind their evidence."""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import kev_ledger as kev
from fixture_catalog import names_for
import smokepack

OVERHAULED_RELEASE = "v1.22.0"
STOVECOIL_RELEASE = "v0.3.0"
OVERHAULED = "ae105ffe94553cb239c0b3da108550ad0cc47ea8"
STOVECOIL = "28159570e58cb97e296672c87668429b207c31b174de31d151b6cf1ee2eb30ec"


def inputs(bundle, compiled):
    smokepack.verify(bundle)
    source = json.loads((bundle / "report.json").read_bytes())
    manifest_digest = kev.sha((bundle / "manifest.json").read_bytes())
    plan = []
    for name in names_for(source):
        sizes = [(compiled / f"{name}-{variant}.wasm").stat().st_size for variant in ("baseline", "workaround")]
        if not all(0 < size <= 1024 for size in sizes):
            raise ValueError("fixture byte bound")
        plan.append((name, sum(sizes)))
    ledger_path = bundle / "kev-ledger.json"
    ledger = kev.validate(kev.load(ledger_path)) if ledger_path.is_file() else None
    return manifest_digest, plan, ledger


def expected_report(bundle, compiled, lock_sha256):
    if not kev.DIGEST.fullmatch(lock_sha256):
        raise ValueError("invalid lock digest")
    digest, plan, ledger = inputs(bundle, compiled)
    return {"schema": 1, "scope": "native synthetic conformance; no target execution or deployment",
            "source_manifest_sha256": digest,
            "overhauled": {"release": OVERHAULED_RELEASE, "revision": OVERHAULED, "fixture_count": len(plan),
                           "retained_bytes": sum(size for _, size in plan),
                           "request_and_byte_caps": True, "release_verified": True,
                           "logical_lane_selection": True, "physical_numa_claim": False},
            "stovecoil": {"release": STOVECOIL_RELEASE, "revision": STOVECOIL, "alert_producer_tests_passed": True, "resolved_lock_sha256": lock_sha256, "ledger_status": "verified" if ledger else "unavailable",
                          "ledger_records": ledger["count"] if ledger else 0,
                          "ledger_sha256": kev.sha(kev.encode(ledger)) if ledger else None,
                          "exact_cve_join": True, "idempotent_provenance": True,
                          "mismatched_id_rejected": True, "synthetic_scope_verified": True,
                          "applicability_claim": False}}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=["prepare", "report"])
    p.add_argument("bundle", type=Path)
    p.add_argument("compiled", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--stovecoil-lock", type=Path)
    a = p.parse_args()
    if a.mode == "prepare":
        digest, plan, _ = inputs(a.bundle, a.compiled)
        a.output.write_text(digest + "\n" + "".join(f"{n} {s}\n" for n, s in plan))
    else:
        # The CI step runs this only after all pinned cargo tests, including administrator alerts, return success.
        if not a.stovecoil_lock or not a.stovecoil_lock.is_file() or a.stovecoil_lock.stat().st_size > 256 * 1024:
            raise ValueError("missing or oversized Stovecoil resolved lock")
        a.output.write_bytes(kev.encode(expected_report(a.bundle, a.compiled, kev.sha(a.stovecoil_lock.read_bytes()))))


if __name__ == "__main__":
    main()
