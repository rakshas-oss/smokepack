import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import smokepack

from tools.production_patch import build

CVE = "CVE-2099-1000"


class ProductionPatchTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / "checkout"
        self.repo.mkdir()
        self.git("init", "-q", "--object-format=sha1")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.invalid")
        self.git("remote", "add", "origin", "https://github.com/rakshas-oss/Overhauled.git")
        (self.repo / "src").mkdir()
        (self.repo / "src" / "example.rs").write_text("fn label() -> u32 { 1 }\n")
        self.git("add", ".")
        self.git("commit", "-qm", "original benign example")
        self.base = self.git("rev-parse", "HEAD").strip()
        (self.repo / "src" / "example.rs").write_text("fn label() -> u32 { 2 }\n")
        (self.repo / "src" / "test.rs").write_text("// local example-only test\n")
        self.git("add", ".")
        self.git("commit", "-qm", "reviewed benign change")
        self.fixed = self.git("rev-parse", "HEAD").strip()
        self.git("checkout", "--detach", self.base)

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.repo), *args], check=True,
                              text=True, capture_output=True, timeout=10).stdout

    def export(self, files=("src/example.rs",), reviewed=True, output=None, name="Overhauled", base=None, fixed=None):
        return build(self.repo, name, base or self.base, fixed or self.fixed, list(files), CVE,
                     output or self.root / "candidate", reviewed)

    def test_real_diff_and_private_evidence(self):
        index_before = (self.repo / ".git" / "index").read_bytes()
        worktree_before = (self.repo / "src" / "example.rs").read_bytes()
        result = self.export(("src/example.rs", "src/test.rs"))
        package = self.root / "candidate"
        self.assertFalse(result["production_approved"])
        self.assertFalse(result["production_deployed"])
        self.assertEqual(result["build_tests"], "not-run")
        self.assertIn("passed against isolated index", result["patch_apply_check"])
        self.assertEqual(len(result["files"]), 2)
        self.assertEqual((self.repo / ".git" / "index").read_bytes(), index_before)
        self.assertEqual((self.repo / "src" / "example.rs").read_bytes(), worktree_before)
        self.assertEqual(self.git("status", "--porcelain"), "")
        patch = package / "candidate.patch"
        self.assertIn(b"diff --git a/src/example.rs b/src/example.rs", patch.read_bytes())
        self.git("apply", "--check", str(patch))
        manifest = json.loads((package / "manifest.json").read_text())
        for filename, digest in manifest.items():
            self.assertEqual(hashlib.sha256((package / filename).read_bytes()).hexdigest(), digest)
        self.assertEqual(result["patch_sha256"], manifest["candidate.patch"])

    def test_optional_verified_advisory_context(self):
        archive = self.root / "archive"
        with patch.object(smokepack, "download", side_effect=TimeoutError):
            sources = smokepack.collect("2026-12-28")
        smokepack.write_bundle(archive, "2026-12-28", sources, "local-test")
        result = build(self.repo, "Overhauled", self.base, self.fixed, ["src/example.rs"], CVE,
                       self.root / "candidate", True, archive)
        self.assertEqual(result["advisory_context"]["status"], "verified-local-archive")
        self.assertEqual(result["advisory_context"]["kev_status"], "unavailable")
        self.assertEqual(result["advisory_context"]["sampled_publisher_references"], [])
        (archive / "report.json").write_text("{}")
        with self.assertRaises((ValueError, KeyError)):
            build(self.repo, "Overhauled", self.base, self.fixed, ["src/example.rs"], CVE,
                  self.root / "tampered", True, archive)
        self.assertFalse((self.root / "tampered").exists())

    def test_reject_unreviewed_wrong_owner_and_checkout_output(self):
        with self.assertRaises(ValueError):
            self.export(reviewed=False)
        with self.assertRaises(ValueError):
            self.export(name="Stovecoil")
        with self.assertRaises(ValueError):
            self.export(output=self.repo / "private")
        with self.assertRaises(ValueError):
            self.export(base=self.fixed, fixed=self.base)
        self.git("remote", "set-url", "origin", "https://github.com/unrelated/Overhauled.git")
        with self.assertRaises(ValueError):
            self.export()
        self.assertFalse((self.root / "candidate").exists())

    def test_reject_traversal_duplicate_and_unsupported(self):
        for files in (("../outside.rs",), (".github/workflows/ci.yml",),
                      ("src/example.rs", "src/example.rs"), ("src/missing.rs",), ("src/*.rs",)):
            with self.subTest(files=files), self.assertRaises(ValueError):
                self.export(files)
        self.assertFalse((self.root / "candidate").exists())

    def test_reject_deletion_and_binary(self):
        self.git("checkout", "--detach", self.fixed)
        (self.repo / "src" / "example.rs").unlink()
        (self.repo / "src" / "binary.rs").write_bytes(b"not text\0")
        self.git("add", "-A")
        self.git("commit", "-qm", "invalid input files")
        bad = self.git("rev-parse", "HEAD").strip()
        self.git("checkout", "--detach", self.base)
        for path in ("src/example.rs", "src/binary.rs"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.export((path,), fixed=bad)
        self.assertFalse((self.root / "candidate").exists())


if __name__ == "__main__":
    unittest.main()
