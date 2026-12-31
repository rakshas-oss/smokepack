import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import kev_ledger as k
import smokepack as s
from tools.kev_context import correlate

DAY = "2026-12-28"
ROOT = Path(__file__).resolve().parents[1]


def fixture(n=10):
    return {"catalogVersion": "2026.12.28", "dateReleased": "2026-12-28T12:00:00Z",
            "count": n, "vulnerabilities": [
                {"cveID": f"CVE-2099-{1000+i}", "dateAdded": "2026-12-23", "dueDate": "2027-01-10",
                 "vendorProject": "Invented Vendor", "product": "Synthetic product", "vulnerabilityName": "Example",
                 "shortDescription": "not retained", "notes": "not retained", "requiredAction": "Follow vendor guidance",
                 "knownRansomwareCampaignUse": "Known" if i == n-1 else "Unknown",
                 "forensicTriage": "Yes" if i == n-1 else "No",
                 "cwes": ["CWE-121"] if i == n-1 else []}
                for i in range(n)]}


def ledger(obj):
    raw = k.encode(obj)
    return k.normalize(raw, k.sha(raw))


class KEVTests(unittest.TestCase):
    def test_full_catalog_and_priority_independent_of_severity(self):
        raw = k.encode(fixture(1867))
        def download(url):
            if url == s.SOURCES["us-cisa-kev"][1]:
                return raw
            raise TimeoutError
        with patch.object(s, "download", side_effect=download):
            sources = s.collect(DAY)
        item = sources["us-cisa-kev"]
        self.assertEqual(item["status"], "ok")
        self.assertEqual(len(item["records"]), 6)
        self.assertEqual(item["kev_catalog"]["count"], 1867)
        ident = "CVE-2099-2866"
        sources["global-nvd"] = {"status": "ok", "feed": s.source_url("global-nvd", DAY), "sha256": "a"*64,
                                 "record_count": 1, "records": [s.record("https://nvd.nist.gov/vuln/detail/"+ident,
                                 DAY, [ident], ["memory"], ("medium", 5.0, "cvss-3.1"))]}
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp)/"bundle"
            s.write_bundle(bundle, DAY, sources, "local-test")
            self.assertEqual(s.verify(bundle), DAY)
            risk = json.loads((bundle/"kev-risk-report.json").read_bytes())
            report = json.loads((bundle/"report.json").read_bytes())
            self.assertEqual(risk["retained_count"], 1867)
            self.assertEqual(risk["matched_sampled_cves"], 1)
            self.assertEqual(risk["local_review_counts"]["urgent-review"], 1)
            self.assertEqual(risk["prioritized_observations"][0]["severity_observations"][0]["severity"], "medium")
            self.assertEqual(report["coverage"]["critical_records"], 0)
            self.assertIn("memory", report["coverage"]["kev_priority_domains"])
            self.assertEqual(len(report["fixtures"]), 16)
            compiled, packaged = Path(tmp)/"compiled", Path(tmp)/"packaged"
            subprocess.run([sys.executable, str(ROOT/"tools/compile_fixtures.py"), str(bundle), str(compiled)], check=True)
            subprocess.run(["node", str(ROOT/"tools/execute_fixtures.mjs"), str(compiled)], check=True)
            subprocess.run([sys.executable, str(ROOT/"tools/package_fixtures.py"), str(bundle), str(compiled),
                            str(packaged), "--native-status", "abandoned", "--platform-status", "abandoned",
                            "--workflow-run", "1234"], check=True)
            completion = json.loads((packaged/"completion.json").read_bytes())
            self.assertEqual(completion["kev"]["retained_count"], 1867)
            index = json.loads((packaged/"cve-index.json").read_bytes())
            self.assertEqual(index["counts"]["distinct_cves"], 1867)
            self.assertEqual(index["counts"]["known_exploited"], 1867)
            self.assertEqual(index["cases"][ident]["source_patch_status"], "requires-reviewed-source")
            from tools.guidance import verified_source
            verified_source(packaged)
            self.assertEqual(completion["platform_matrix_status"], "abandoned")
            self.assertFalse(completion["production_deployed"])
            (bundle/"kev-ledger.json").write_text("{}")
            with self.assertRaises((ValueError, KeyError)):
                s.verify(bundle)

    def test_duplicate_counts_and_flags(self):
        obj = fixture(2)
        obj["vulnerabilities"][1]["cveID"] = obj["vulnerabilities"][0]["cveID"]
        with self.assertRaises(ValueError):
            ledger(obj)
        obj = fixture(2)
        obj["count"] = True
        with self.assertRaises(ValueError):
            ledger(obj)
        obj = fixture(2)
        obj["vulnerabilities"][0]["dueDate"] = "not-a-date"
        with self.assertRaises(ValueError):
            ledger(obj)
        obj = fixture(2)
        obj["vulnerabilities"][0]["forensicTriage"] = "bogus"
        with self.assertRaises(ValueError):
            ledger(obj)

    def test_delta_and_stale(self):
        before = ledger(fixture(2))
        obj = fixture(2)
        obj["catalogVersion"] = "2026.12.29"
        obj["dateReleased"] = "2026-12-29T12:00:00Z"
        obj["vulnerabilities"][0]["product"] = "Updated product"
        obj["vulnerabilities"][1]["cveID"] = "CVE-2099-1002"
        after = ledger(obj)
        change = k.delta(before, after)
        self.assertEqual(change["added"], ["CVE-2099-1002"])
        self.assertEqual(change["removed"], ["CVE-2099-1001"])
        self.assertEqual(change["updated"], ["CVE-2099-1000"])
        self.assertEqual(k.delta(after, before)["status"], "stale")
        self.assertEqual(k.delta(None, before)["status"], "initial")

    def test_archive_delta_pointer(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def archive(obj, day, run):
                path = f"fixtures/{day}"
                current = root/path/"kev-ledger.json"
                current.parent.mkdir(parents=True)
                current.write_bytes(k.encode(ledger(obj)))
                pointer = root/"kev/LATEST.json"
                k.archive_delta(root, path, current, root/"next.json", day, run, "1")
                (root/"next.json").replace(pointer)
                return json.loads(pointer.read_bytes())
            first = archive(fixture(2), DAY, "1")
            obj = fixture(3)
            obj["dateReleased"] = "2026-12-29T12:00:00Z"
            second = archive(obj, "2026-12-29", "2")
            self.assertNotEqual(first["sha256"], second["sha256"])
            delta = json.loads((root/second["delta"]).read_bytes())
            self.assertEqual(delta["added"], ["CVE-2099-1002"])
            stale = archive(fixture(1), "2026-12-30", "3")
            self.assertEqual(stale, second)

    def test_cisa_advisory_metadata_only(self):
        raw = b'<rss><channel><item><title>Example CVE-2099-1234</title><link>https://www.cisa.gov/news-events/cybersecurity-advisories/aa99-001a</link><description>Not retained</description></item></channel></rss>'
        rows, count = s.parse("us-cisa-advisories", raw, DAY)
        self.assertEqual(count, 1)
        self.assertEqual(rows[0]["cves"], ["CVE-2099-1234"])
        self.assertNotIn("description", rows[0])

    def test_local_vex_and_sbom_claims(self):
        kev = ledger(fixture(2))
        bom = {"bomFormat": "CycloneDX", "vulnerabilities": [{"id": "CVE-2099-1000", "affects": [{"ref": "pkg:generic/example"}]}]}
        vex = {"@context": "https://openvex.dev/ns/v0.2.0", "statements": [
            {"vulnerability": {"name": "CVE-2099-1000"}, "products": [{"@id": "pkg:generic/example"}], "status": "not_affected"},
            {"vulnerability": {"name": "CVE-2099-9999"}, "products": [], "status": "affected"}]}
        result = correlate(kev, bom, vex)
        self.assertEqual(result["known_exploited_matches"], 1)
        self.assertEqual(len(result["claims"]), 2)
        self.assertTrue(all(row["applicability"] == "unverified-document-claim" for row in result["claims"]))
        self.assertIn("not_affected", {row.get("claimed_status") for row in result["claims"]})
