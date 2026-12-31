"""Build unsigned Smokepack proposals for known toy WASM artifacts only.

The invented alert and CVE are integration-test inputs, never production claims.
"""
import argparse
import hashlib
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fixture_catalog import LEGACY, NAMES
from tools.patch_plan import proposal

TARGET = "smokepack-ephemeral"
ASSET = "synthetic-regression"
CVE = "CVE-2099-1000"
NOW = 2


def proposal_bytes(compiled, name):
    if name not in NAMES:
        raise ValueError("unrecognized synthetic fixture")
    with tempfile.TemporaryDirectory(prefix="smokepack-synthetic-alert-") as tmp:
        alert = Path(tmp) / "alert.json"
        alert.write_text(json.dumps({
            "schema": "stovecoil.alerts.v1", "ok": True, "generated": 1, "total": 1,
            "rows": [{"target": TARGET, "asset": ASSET, "cve": CVE, "priority": 0}],
        }), encoding="ascii")
        args = argparse.Namespace(alerts=alert, target=TARGET, asset=ASSET, cve=CVE,
                                  kind="wasm", component=name, generation=2,
                                  baseline=compiled / f"{name}-baseline.wasm",
                                  artifact=compiled / f"{name}-workaround.wasm")
        manifest, review = proposal(args, NOW)
        if review["deployment_authorized"] is not False:
            raise ValueError("synthetic proposal must remain unsigned")
        return json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("ascii")


def prepare(compiled):
    report = json.loads((compiled / "compile-report.json").read_bytes())
    fixtures = report["fixtures"]
    names = tuple(item["fixture_id"] for item in fixtures)
    if names not in (LEGACY, NAMES):
        raise ValueError("unrecognized reviewed fixture set")
    for item in fixtures:
        name = item["fixture_id"]
        for variant in ("baseline", "workaround"):
            path = compiled / f"{name}-{variant}.wasm"
            if not path.is_file() or path.is_symlink() or not 0 < path.stat().st_size <= 1024:
                raise ValueError("invalid synthetic artifact")
            raw = path.read_bytes()
            if hashlib.sha256(raw).hexdigest() != item["compiled"][variant]["wasm_sha256"]:
                raise ValueError("synthetic artifact identity mismatch")
        (compiled / f"{name}-proposal.json").write_bytes(proposal_bytes(compiled, name))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("compiled", type=Path)
    prepare(parser.parse_args().compiled)
