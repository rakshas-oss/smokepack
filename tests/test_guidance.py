import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import kev_ledger as kev
import smokepack as s
from test_kev_ledger import DAY, fixture
from tools.guidance import demo, remediation
from tools.native_evidence import expected_report

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from package_fixtures import package


class GuidanceTests(unittest.TestCase):
    def test_guidance_and_native_archive_identity(self):
        data = kev.encode(fixture(3))
        def download(url):
            if url == s.SOURCES["us-cisa-kev"][1]:
                return data
            raise TimeoutError
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            bundle, compiled, out = [root / name for name in ("bundle", "compiled", "package")]
            with patch.object(s, "download", side_effect=download):
                s.write_bundle(bundle, DAY, s.collect(DAY), "local-test")
            row = remediation(bundle, "CVE-2099-1000")
            self.assertEqual(row["kev_status"], "listed")
            self.assertEqual(row["publisher_record"]["requiredAction"], "Follow vendor guidance")
            self.assertFalse(row["deployment_authorized"])
            self.assertEqual(remediation(bundle, "CVE-2099-9999")["kev_status"], "not-listed-in-snapshot")
            with self.assertRaises(ValueError):
                remediation(bundle, "../file")
            toy = demo(bundle, "value-range")
            self.assertTrue(toy["candidate_passed"])
            self.assertTrue(toy["baseline_failing_vectors"])
            self.assertTrue(toy["positive_controls"])
            subprocess.run([sys.executable, str(ROOT / "tools/compile_fixtures.py"), str(bundle), str(compiled)],
                           check=True, timeout=10, capture_output=True)
            subprocess.run(["node", str(ROOT / "tools/execute_fixtures.mjs"), str(compiled)],
                           check=True, timeout=10, capture_output=True)
            # Test only the evidence acceptance contract; this does not execute Rust.
            lock = b"# Invented lockfile for packaging test\nversion = 4\n"
            (root / "stovecoil-Cargo.lock").write_bytes(lock)
            expected = expected_report(bundle, compiled, kev.sha(lock))
            self.assertEqual(expected["stovecoil"]["ledger_records"], 3)
            self.assertEqual(expected["overhauled"]["fixture_count"], 16)
            evidence = root / "native.json"
            evidence.write_bytes(kev.encode(expected))
            package(bundle, compiled, None, out, "pending", "0", ecosystem_status="passed", ecosystem_report=evidence)
            self.assertEqual(json.loads((out / "completion.json").read_bytes())["native_ecosystem_status"], "passed")
            self.assertEqual(remediation(out, "CVE-2099-1000"), row)
            self.assertEqual(demo(out, "value-range"), toy)
            expected["stovecoil"]["ledger_records"] = 2
            evidence.write_bytes(kev.encode(expected))
            with self.assertRaises(ValueError):
                package(bundle, compiled, None, root / "forged", "pending", "0",
                        ecosystem_status="passed", ecosystem_report=evidence)
            evidence.write_bytes(kev.encode(expected_report(bundle, compiled, kev.sha(lock))))
            (root / "stovecoil-Cargo.lock").write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                package(bundle, compiled, None, root / "tampered-lock", "pending", "0",
                        ecosystem_status="passed", ecosystem_report=evidence)
            (out / "value-range/vectors.json").write_text("[]")
            with self.assertRaises(ValueError):
                demo(out, "value-range")

    def test_no_feed_is_not_no_exposure(self):
        with tempfile.TemporaryDirectory() as temp:
            bundle = Path(temp) / "bundle"
            with patch.object(s, "download", side_effect=TimeoutError):
                s.write_bundle(bundle, DAY, s.collect(DAY), "local-test")
            result = remediation(bundle, "CVE-2099-1000")
            self.assertEqual(result["kev_status"], "unavailable")
            self.assertIsNone(result["publisher_record"])
            self.assertFalse(result["deployment_authorized"])


if __name__ == "__main__":
    unittest.main()
