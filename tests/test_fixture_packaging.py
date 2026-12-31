import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import smokepack

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from package_fixtures import package, sha  # noqa: E402
from readable_reports import archive_latest  # noqa: E402


class FixturePackagingTests(unittest.TestCase):
    def test_host_evidence_and_tampered_binary(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            bundle, compiled = root / "bundle", root / "compiled"
            with patch.object(smokepack, "download", side_effect=TimeoutError):
                sources = smokepack.collect("2026-12-27")
            smokepack.write_bundle(bundle, "2026-12-27", sources, "local-test")
            smokepack.verify(bundle, "local-test")
            subprocess.run([sys.executable, str(ROOT / "tools/compile_fixtures.py"), str(bundle), str(compiled)],
                           check=True, timeout=10, capture_output=True)
            subprocess.run(["node", str(ROOT / "tools/execute_fixtures.mjs"), str(compiled)],
                           check=True, timeout=10, capture_output=True)
            from tools.synthetic_release_proposal import prepare, proposal_bytes, CVE, TARGET
            prepare(compiled)
            for fixture in smokepack.NAMES:
                raw = (compiled / f"{fixture}-proposal.json").read_bytes()
                self.assertEqual(raw, proposal_bytes(compiled, fixture))
                manifest_value = json.loads(raw)
                self.assertEqual(manifest_value["advisory"], CVE)
                self.assertEqual(manifest_value["target"], TARGET)
                self.assertEqual(manifest_value["generation"], 2)
                self.assertEqual(bytes(manifest_value["replacement_sha256"]).hex(),
                                 sha((compiled / f"{fixture}-workaround.wasm").read_bytes()))
            out = root / "completed"
            package(bundle, compiled, None, out, "pending", "1234")
            report = json.loads((out / "completion.json").read_text())
            self.assertEqual(report["fixture_production_status"], "completed")
            self.assertEqual(report["fixture_count"], 16)
            index = json.loads((out / "cve-index.json").read_text())
            self.assertEqual(index["counts"]["distinct_cves"], 0)
            self.assertEqual(index["kev_status"], "unavailable")
            self.assertEqual(report["cve_review_index"], index["counts"])
            self.assertEqual(report["workaround_passed"], report["vector_count"])
            self.assertLess(report["baseline_passed"], report["vector_count"])
            self.assertEqual(len(report["coverage"]["domains"]), 8)
            self.assertTrue(all(v["planned"] == v["host_passed"] == 2 for v in report["coverage"]["domains"].values()))
            self.assertEqual(report["native_shf_status"], "pending")
            self.assertFalse(report["production_deployed"])
            readme = (out / "README.md").read_text()
            self.assertIn("No queries responded", readme)
            self.assertIn("Native YuKKi-OS SHF validation (Linux) | Pending", readme)
            self.assertIn("Feed queries responding | 0/15", readme)
            self.assertIn("Critical advisory identifiers", readme)
            self.assertNotIn("[Native Security Hypercompiler Fabric execution evidence]", readme)
            manifest = json.loads((out / "manifest.json").read_text())
            for item in report["fixtures"]:
                name = item["fixture_id"]
                path = f"{name}/README.md"
                content = (out / path).read_bytes()
                self.assertEqual(manifest[path], sha(content))
                self.assertIn(f"]({path})", readme)
                self.assertIn(b"candidate.diff", content)
            self.assertEqual(manifest["README.md"], sha(readme.encode()))
            self.assertEqual(manifest["cve-index.json"], sha((out / "cve-index.json").read_bytes()))
            from tools.guidance import verified_source
            verified_source(out)
            # A recomputed manifest must not permit invented CVE observations.
            index["cases"]["CVE-2099-9999"] = {}
            (out / "cve-index.json").write_text(json.dumps(index))
            manifest["cve-index.json"] = sha((out / "cve-index.json").read_bytes())
            (out / "manifest.json").write_text(json.dumps(manifest))
            with self.assertRaises(ValueError):
                verified_source(out)
            latest = archive_latest(report, "fixtures/_runs/2026-12-27/1234-1")
            self.assertIn("fixtures/_runs/2026-12-27/1234-1/README.md", latest)
            self.assertIn("Pending", latest)
            self.assertIn("fixtures/_runs/2026-12-27/1234-1/cve-index.json", latest)
            self.assertIn("None", latest)
            with self.assertRaises(ValueError):
                archive_latest(report, "fixtures/_runs/2026-12-27/9999-1")
            with self.assertRaises(ValueError):
                archive_latest(report, "../fixtures/2026-12-27")
            with self.assertRaises(ValueError):
                package(bundle, compiled, None, root / "unjustified", "passed", "1234")
            binary = compiled / "generation-order-workaround.wasm"
            binary.write_bytes(binary.read_bytes() + b"x")
            with self.assertRaises(ValueError):
                package(bundle, compiled, None, root / "tampered", "failed", "1234")


if __name__ == "__main__":
    unittest.main()
