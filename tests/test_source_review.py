import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import smokepack as s
from test_kev_ledger import DAY
from tools.source_review import review, MAX_FILE_BYTES, MAX_LINES

ROOT = Path(__file__).resolve().parents[1]
CVE = "CVE-2099-1000"


class SourceReviewTests(unittest.TestCase):
    def test_local_comparison_and_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "local"
            fixed = root / "fixed"
            source.mkdir()
            fixed.mkdir()
            (source / "rule.rs").write_text("// CVE-2099-1000\nfn rule() -> bool { false }\n")
            (fixed / "rule.rs").write_text("// CVE-2099-1000\nfn rule() -> bool { true }\n")
            result = review({"cve": CVE}, source, ["rule.rs"], fixed)
            row = result["source_files"][0]
            self.assertEqual(row["comparison"], "different-bytes")
            self.assertEqual(row["local"]["mention_lines"], [1])
            self.assertEqual(row["line_changes"]["changed_ranges"][0]["local_start"], 2)
            self.assertEqual(row["line_changes"]["added_lines_in_reference"], 1)
            self.assertNotIn("fn rule", json.dumps(result))
            self.assertIn("unknown", result["applicability"])
            self.assertEqual(review({"cve": CVE}, source, ["rule.rs"])["source_files"][0]["comparison"],
                             "reference-not-provided")
            with patch.object(s, "download", side_effect=TimeoutError):
                s.write_bundle(root / "bundle", DAY, s.collect(DAY), "local-test")
            cli = subprocess.run([sys.executable, str(ROOT / "tools/guidance.py"), "source-review",
                                  str(root / "bundle"), "--cve", CVE, "--source-root", str(source),
                                  "--reference-root", str(fixed), "--file", "rule.rs"],
                                 check=True, capture_output=True, text=True, timeout=10)
            actual = json.loads(cli.stdout)
            self.assertEqual(actual["advisory_context"]["kev_status"], "unavailable")
            self.assertEqual(actual["source_files"], result["source_files"])
            self.assertFalse(actual["advisory_context"]["deployment_authorized"])

    def test_limits_and_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            source.mkdir()
            (source / "good.rs").write_text("// Example\n")
            (root / "outside.rs").write_text("outside")
            (source / "big.rs").write_bytes(b"x" * (MAX_FILE_BYTES + 1))
            (source / "many.rs").write_text("x\n" * (MAX_LINES + 1))
            (source / "binary.rs").write_bytes(b"a\x00b")
            (source / "invalid.rs").write_bytes(b"\xff")
            for filename in ("../outside.rs", "/outside.rs", "good.exe", "big.rs", "many.rs", "binary.rs", "invalid.rs", "missing.rs"):
                with self.subTest(filename=filename), self.assertRaises(ValueError):
                    review({"cve": CVE}, source, [filename])
            try:
                (source / "link.rs").symlink_to(root / "outside.rs")
            except OSError:
                pass
            else:
                with self.assertRaises(ValueError):
                    review({"cve": CVE}, source, ["link.rs"])
            with self.assertRaises(ValueError):
                review({"cve": CVE}, source, ["good.rs", "good.rs"])
            with self.assertRaises(ValueError):
                review({"cve": CVE}, source, ["good.rs"], source)
            fixed = root / "fixed"
            fixed.mkdir()
            self.assertEqual(review({"cve": CVE}, source, ["good.rs"], fixed)["source_files"][0]["comparison"],
                             "reference-file-missing")


if __name__ == "__main__":
    unittest.main()
