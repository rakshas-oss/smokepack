import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import kev_ledger as kev
import smokepack
from tools.archive_candidate import archive_candidate
from tools.archive_plan import replay
from tools.cve_index import build_index, index_bytes
from test_kev_ledger import fixture, ledger, DAY

CVE = "CVE-2099-1001"
OTHER = "CVE-2099-1000"


class IndexTests(unittest.TestCase):
    def test_merge_sources_and_full_kev_without_claiming_applicability(self):
        catalog = ledger(fixture(2))
        row = {"cves": [CVE, CVE], "url": "https://example.invalid/advisory", "published": DAY,
               "categories": ["identity"], "severity": "critical", "severity_basis": "publisher-label"}
        report = {"date": DAY, "revision": "test", "source_status": "partial_sources",
                  "sources": {"a": {"status": "ok", "records": [row]},
                              "b": {"status": "unavailable"}}}
        result = build_index(report, catalog, "a" * 64)
        self.assertEqual(result["counts"], {"distinct_cves": 2, "critical_observed": 1, "known_exploited": 2})
        case = result["cases"][CVE]
        self.assertEqual(len(case["observations"]), 1)
        self.assertEqual(case["domains"], ["identity", "memory"])
        self.assertEqual(case["applicability"], "not-determined")
        self.assertEqual(case["source_patch_status"], "requires-reviewed-source")
        self.assertEqual(result["cases"][OTHER]["observations"], [])
        self.assertEqual(result["source_availability"]["b"], "unavailable")
        self.assertEqual(index_bytes(result), index_bytes(build_index(report, catalog, "a" * 64)))

    def test_unavailable_kev_is_not_an_empty_catalog(self):
        report = {"date": DAY, "revision": "test", "source_status": "no_sources", "sources": {}}
        result = build_index(report, None, "b" * 64)
        self.assertEqual(result["kev_status"], "unavailable")
        self.assertEqual(result["counts"]["distinct_cves"], 0)


class PrivateCasesTests(unittest.TestCase):
    OBJECT_FORMAT = "sha1"
    REPOSITORY = "Overhauled"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.checkout = self.root / "checkout"
        self.checkout.mkdir()
        self.git("init", "-q", "--object-format=" + self.OBJECT_FORMAT)
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "Test")
        self.git("remote", "add", "origin", f"https://github.com/rakshas-oss/{self.REPOSITORY}.git")
        (self.checkout / "example.py").write_text("def label():\n    return 'before'\n")
        self.git("add", ".")
        self.git("commit", "-qm", "invented benign baseline")
        self.base = self.git("rev-parse", "HEAD").strip()
        (self.checkout / "example.py").write_text("def label():\n    return 'after'\n")
        (self.checkout / "test_example.py").write_text("from example import label\n\ndef test_label():\n    assert label() == 'after'\n")
        self.git("add", ".")
        self.git("commit", "-qm", "invented reviewed change and regression")
        self.fixed = self.git("rev-parse", "HEAD").strip()
        self.git("checkout", "--detach", self.base)
        self.advisory = self.root / "advisory"
        raw = kev.encode(fixture(2))

        def download(url):
            if url == smokepack.SOURCES["us-cisa-kev"][1]:
                return raw
            raise TimeoutError
        with patch.object(smokepack, "download", side_effect=download):
            smokepack.write_bundle(self.advisory, DAY, smokepack.collect(DAY), "local-test")
        self.private = self.root / "private"

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.checkout), *args], timeout=10, check=True,
                              text=True, capture_output=True).stdout

    def create(self, cve=CVE, reviewed=True, root=None, regression=("test_example.py",)):
        return archive_candidate(self.checkout, self.REPOSITORY, self.base, self.fixed,
                                 ["example.py", "test_example.py"], list(regression), cve,
                                 self.advisory, root or self.private, reviewed)

    def test_archive_dedupe_and_distinct_cve_identity(self):
        first = self.create()
        dest = Path(first["path"])
        self.assertEqual(first["status"], "archived")
        case = json.loads((dest / "case.json").read_bytes())
        self.assertEqual(case["identity"]["cve"], CVE)
        review = json.loads((dest / "review.json").read_bytes())
        self.assertEqual(review["git_object_format"], self.OBJECT_FORMAT)
        self.assertEqual(len(review["base_commit"]), 64 if self.OBJECT_FORMAT == "sha256" else 40)
        self.assertEqual(len(review["files"][0]["fixed_git_blob"]), len(self.base))
        self.assertEqual(case["identity"]["regression_files"], ["test_example.py"])
        self.assertEqual(case["regression_status"], "changed-files-present; execution-not-verified")
        self.assertFalse(case["production_approved"])
        self.assertEqual(case["advisory_snapshot"]["observation"]["kev"]["date_added"], "2026-12-23")
        self.assertEqual(self.create()["status"], "already-archived")
        other = self.create(cve=OTHER)
        self.assertNotEqual(other["case_id"], first["case_id"])
        self.assertEqual(self.git("status", "--porcelain"), "")
        self.assertEqual(self.git("rev-parse", "HEAD").strip(), self.base)

    def test_plan_replay_preserves_success_and_reports_blocked(self):
        plan = self.root / "plan.json"
        case = {"repository": self.REPOSITORY, "checkout": str(self.checkout), "base": self.base,
                "fixed": self.fixed, "cve": CVE, "files": ["example.py", "test_example.py"],
                "regression_files": ["test_example.py"]}
        plan.write_text(json.dumps({"schema": 1, "cases": [case, {**case, "cve": "CVE-2099-9999"}]}))
        first = replay(plan, self.advisory, self.private, True)
        self.assertEqual([r["status"] for r in first], ["archived", "blocked"])
        second = replay(plan, self.advisory, self.private, True)
        self.assertEqual([r["status"] for r in second], ["already-archived", "blocked"])
        with self.assertRaises(ValueError):
            replay(plan, self.advisory, self.private, False)

    def test_wrong_object_id_length_rejected_before_resolution(self):
        from tools.production_patch import exact_commit
        wrong = self.base[:40] if self.OBJECT_FORMAT == "sha256" else self.base + "0" * 24
        with self.assertRaisesRegex(ValueError, "length does not match"):
            exact_commit(self.checkout, wrong)
        with self.assertRaises(ValueError):
            exact_commit(self.checkout, self.base[:12])

    def test_tamper_rejected(self):
        dest = Path(self.create()["path"])
        (dest / "candidate.patch").write_bytes(b"tampered")
        with self.assertRaises(ValueError):
            self.create()
        self.assertEqual((dest / "candidate.patch").read_bytes(), b"tampered")

    def test_missing_match_and_unreviewed_or_no_regression(self):
        for kwargs in ({"cve": "CVE-2099-9999"}, {"reviewed": False}, {"regression": ()},
                       {"regression": ("example.py", "test_example.py")}, {"regression": ("missing.py",)}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.create(**kwargs)
        self.assertFalse(self.private.exists())

    def test_reject_git_tree_and_symlink(self):
        with self.assertRaises(ValueError):
            self.create(root=self.checkout / "archive")
        target = self.root / "actual"
        target.mkdir(mode=0o700)
        link = self.root / "alias"
        try:
            link.symlink_to(target, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")
        with self.assertRaises(ValueError):
            self.create(root=link)
        self.assertEqual(list(target.iterdir()), [])


class StovecoilSha256CasesTests(PrivateCasesTests):
    OBJECT_FORMAT = "sha256"
    REPOSITORY = "Stovecoil"


if __name__ == "__main__":
    unittest.main()
