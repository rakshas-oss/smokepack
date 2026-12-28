import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import smokepack as s
from fixture_catalog import CATALOG, DOMAINS, NAMES, coverage_plan, vectors_for


class CoverageTests(unittest.TestCase):
    def test_reviewed_catalog_and_daily_rotation(self):
        self.assertEqual(len(NAMES), 16)
        self.assertEqual(len(DOMAINS), 8)
        self.assertTrue(all(sum(row[0] == domain for row in CATALOG.values()) == 2 for domain in DOMAINS))
        first = coverage_plan("2026-12-27", {})
        second = coverage_plan("2026-12-28", {})
        self.assertNotEqual(first["rotation_domain"], second["rotation_domain"])
        source = {"public": {"records": [{"categories": ["identity"], "severity": "critical"}, {"categories": ["identity"], "severity": "critical"},
                                         {"categories": ["memory"], "severity": "critical"}, {"categories": []},
                                         {"categories": ["concurrency"], "severity": "high"}]}}
        plan = coverage_plan("2026-12-27", source)
        self.assertEqual(plan["priority_domains"], ["identity", "memory"])
        self.assertEqual(plan["unclassified_records"], 1)
        self.assertEqual(plan["critical_records"], 3)
        self.assertEqual(plan["severity_counts"]["high"], 1)
        self.assertNotIn("concurrency", plan["priority_domains"])
        self.assertEqual(len(vectors_for("label-consistency", "2026-12-27", plan)), 4)
        for name in NAMES:
            self.assertIn(name, plan["catalog_fixtures"])

    def test_global_metadata_adapters(self):
        nvd = {"vulnerabilities": [{"cve": {"id": "CVE-2099-999999", "published": "2026-12-25T00:00:00",
                  "weaknesses": [{"description": [{"value": "CWE-287"}, {"value": "CWE-99999"}]}]}}]}
        records, count = s.parse("global-nvd", json.dumps(nvd).encode(), "2026-12-27")
        self.assertEqual(count, 1)
        self.assertEqual(records[0]["categories"], ["identity"])
        self.assertIn("pubStartDate", s.source_url("global-nvd", "2026-12-27"))
        ghsa = [{"ghsa_id": "GHSA-abcd-efgh-ijkl", "html_url": "https://github.com/advisories/GHSA-abcd-efgh-ijkl",
                 "published_at": "2026-12-25T00:00:00Z", "cve_id": None, "cwes": [{"cwe_id": "CWE-362"}]}]
        self.assertEqual(s.parse("global-ghsa", json.dumps(ghsa).encode(), "2026-12-27")[0][0]["categories"], ["concurrency"])
        cve = {"new": [{"cveId": "CVE-2099-999999", "githubLink": "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2099/999xxx/CVE-2099-999999.json"}], "updated": []}
        self.assertEqual(s.parse("global-cve-program", json.dumps(cve).encode(), "2026-12-27")[0][0]["cves"], ["CVE-2099-999999"])
        self.assertEqual(s.parse("global-cve-program", b'{"new":[],"updated":[]}', "2026-12-27"), ([], 0))
        euvd = [{"id": "EUVD-2099-999999", "aliases": "CVE-2099-999999", "datePublished": "Dec 26, 2026, 8:40:20 PM"}]
        self.assertEqual(s.parse("eu-enisa-euvd", json.dumps(euvd).encode(), "2026-12-27")[0][0]["published"], "2026-12-26")
        rustsec = b'<a href="/advisories/RUSTSEC-2099-9999.html">Example</a>'
        self.assertEqual(s.parse("rustsec", rustsec, "2026-12-27")[1], 1)
        ghsa[0]["html_url"] = "https://example.com/advisories/GHSA-abcd-efgh-ijkl"
        with self.assertRaises(ValueError):
            s.parse("global-ghsa", json.dumps(ghsa).encode(), "2026-12-27")

    def test_critical_feed_filter_and_severity(self):
        def row(ident, metric, version, score):
            return {"cve": {"id": ident, "published": "2026-12-25",
                            "metrics": {metric: [{"cvssData": {"version": version, "baseScore": score}}]}}}
        rows = [row("CVE-2099-1111", "cvssMetricV31", "3.1", 9.8),
                row("CVE-2099-2222", "cvssMetricV40", "4.0", 9.0),
                row("CVE-2099-3333", "cvssMetricV31", "3.1", 8.9),
                row("CVE-2099-4444", "cvssMetricV2", "2.0", 10),
                row("CVE-2099-5555", "cvssMetricV31", "3.1", True)]
        raw = json.dumps({"vulnerabilities": rows}).encode()
        records, count = s.parse("global-nvd-critical-v3", raw, "2026-12-27")
        self.assertEqual(count, 2)
        self.assertTrue(all(r["severity"] == "critical" for r in records))
        self.assertEqual({r["severity_score"] for r in records}, {9.8, 9.0})
        all_records, _ = s.parse("global-nvd", raw, "2026-12-27")
        self.assertEqual([r["severity"] for r in all_records].count("unknown"), 2)
        self.assertIn("cvssV3Severity=CRITICAL", s.source_url("global-nvd-critical-v3", "2026-12-27"))
        self.assertIn("cvssV4Severity=CRITICAL", s.source_url("global-nvd-critical-v4", "2026-12-27"))
        self.assertIn("severity=critical", s.source_url("global-ghsa-critical", "2026-12-27"))
        gh = {"ghsa_id": "GHSA-abcd-efgh-ijkl", "html_url": "https://github.com/advisories/GHSA-abcd-efgh-ijkl",
              "severity": "critical", "cve_id": "CVE-2099-1111"}
        rec, _ = s.parse("global-ghsa-critical", json.dumps([gh]).encode(), "2026-12-27")
        self.assertEqual(rec[0]["severity_basis"], "publisher-label")
        gh["severity"] = "high"
        self.assertEqual(s.parse("global-ghsa-critical", json.dumps([gh]).encode(), "2026-12-27"), ([], 0))
        eu = {"id": "EUVD-2099-1111", "baseScore": 9.1, "baseScoreVersion": "3.1"}
        self.assertEqual(s.parse("eu-enisa-euvd", json.dumps([eu]).encode(), "2026-12-27")[0][0]["severity"], "critical")
        eu["baseScoreVersion"] = "2.0"
        self.assertEqual(s.parse("eu-enisa-euvd", json.dumps([eu]).encode(), "2026-12-27")[0][0]["severity"], "unknown")
        with patch.object(s, "download", side_effect=TimeoutError):
            sources = s.collect("2026-12-27")
        for name in ("global-nvd", "global-nvd-critical-v3"):
            sources[name] = {"status": "ok", "feed": s.source_url(name, "2026-12-27"), "sha256": s.sha(raw),
                             "record_count": count if name.endswith("v3") else len(all_records),
                             "records": records if name.endswith("v3") else all_records}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bundle"
            s.write_bundle(path, "2026-12-27", sources, "local-test")
            s.verify(path)
            report = json.loads((path / "critical-feed-report.json").read_text())
            self.assertEqual(report["critical_record_count"], 4)
            self.assertEqual(report["distinct_critical_cve_count"], 2)
            self.assertEqual(len(report["critical_records"]), 4)

    def test_coverage_report_tamper(self):
        with patch.object(s, "download", side_effect=TimeoutError):
            sources = s.collect("2026-12-27")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bundle"
            s.write_bundle(path, "2026-12-27", sources, "local-test")
            s.verify(path)
            report = json.loads((path / "report.json").read_text())
            self.assertEqual(len(report["fixtures"]), 16)
            self.assertEqual(report["source_status"], "no_sources")
            report["coverage"]["enhanced_domains"] = ["wasm"]
            (path / "report.json").write_text(json.dumps(report))
            with self.assertRaises(ValueError):
                s.verify(path)
