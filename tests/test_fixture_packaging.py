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
from package_fixtures import package  # noqa: E402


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
            out = root / "completed"
            package(bundle, compiled, None, out, "pending", "1234")
            report = json.loads((out / "completion.json").read_text())
            self.assertEqual(report["fixture_production_status"], "completed")
            self.assertEqual(report["fixture_count"], 16)
            self.assertEqual(report["workaround_passed"], report["vector_count"])
            self.assertLess(report["baseline_passed"], report["vector_count"])
            self.assertEqual(len(report["coverage"]["domains"]), 8)
            self.assertTrue(all(v["planned"] == v["host_passed"] == 2 for v in report["coverage"]["domains"].values()))
            self.assertEqual(report["native_shf_status"], "pending")
            self.assertFalse(report["production_deployed"])
            with self.assertRaises(ValueError):
                package(bundle, compiled, None, root / "unjustified", "passed", "1234")
            binary = compiled / "generation-order-workaround.wasm"
            binary.write_bytes(binary.read_bytes() + b"x")
            with self.assertRaises(ValueError):
                package(bundle, compiled, None, root / "tampered", "failed", "1234")


if __name__ == "__main__":
    unittest.main()
