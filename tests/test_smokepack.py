import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import smokepack as s

DAY = "2026-12-27"


class ArchiveTests(unittest.TestCase):
    def test_rss_atom_rdf(self):
        for data in [
            '<rss><channel><item><title>Example</title><link>https://www.cyber.gc.ca/en/example</link><pubDate>Wed, 23 Dec 2026 12:00:00 GMT</pubDate></item></channel></rss>',
            '<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>Example</title><link href="https://www.cyber.gc.ca/en/example"/><updated>2026-12-23T12:00:00Z</updated></entry></feed>',
            '<rdf:RDF xmlns:rdf="urn:example" xmlns="http://purl.org/rss/1.0/"><item><title>Example</title><link>https://www.cyber.gc.ca/en/example</link><date>2026-12-23</date></item></rdf:RDF>',
        ]:
            records, count = s.parse("canada-cccs", data.encode(), DAY)
            self.assertEqual(count, 1)
            self.assertEqual(records[0]["published"], "2026-12-23")

    def test_kev_and_html(self):
        data = s.encode({"count": 1, "vulnerabilities": [{"cveID": "CVE-2099-999999", "dateAdded": DAY}]})
        records, count = s.parse("us-cisa-kev", data, DAY)
        self.assertEqual(count, 1)
        self.assertEqual(records[0]["cves"], ["CVE-2099-999999"])
        records, count = s.parse("eu-cert", b'<a href="/publications/security-advisories/2099-999/">Example</a>', DAY)
        self.assertEqual(count, 1)
        self.assertTrue(records[0]["url"].endswith("2099-999/"))
        records, count = s.parse("au-acsc", b'<a href="/alert/example">Example</a>', DAY)
        self.assertEqual(count, 1)
        self.assertTrue(records[0]["url"].endswith("/alert/example"))

    def test_bounds_and_unsafe_links(self):
        with self.assertRaises(ValueError):
            s.parse("canada-cccs", b'<!DOCTYPE rss><rss/>', DAY)
        with self.assertRaises(ValueError):
            s.parse("canada-cccs", b'<rss>' + b'<x>' * 50 + b'</x>' * 50 + b'</rss>', DAY)
        with self.assertRaises(ValueError):
            s.parse("canada-cccs", b'x' * (s.LIMIT + 1), DAY)
        self.assertIsNone(s.safe_link("https://evil.example/test", "https://www.cyber.gc.ca", ("www.cyber.gc.ca",)))
        self.assertIsNone(s.safe_link("https://www.cyber.gc.ca@evil.example/x", "https://www.cyber.gc.ca", ("www.cyber.gc.ca",)))

    def test_offline_bundle_and_tamper(self):
        with patch.object(s, "download", side_effect=TimeoutError):
            sources = s.collect(DAY)
        self.assertTrue(all(x["status"] == "unavailable" for x in sources.values()))
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "bundle"
            s.write_bundle(path, DAY, sources, "local-test")
            self.assertEqual(s.verify(path), DAY)
            report = json.loads((path / "report.json").read_text())
            self.assertEqual(report["source_status"], "no_sources")
            self.assertEqual(report["evaluation"], "passed")
            (path / "fixtures/value-range/candidate.diff").write_text("altered")
            with self.assertRaises(ValueError):
                s.verify(path)

    def test_partial_and_extra_file(self):
        with patch.object(s, "download", side_effect=TimeoutError):
            sources = s.collect(DAY)
        sources["us-cisa-kev"] = {"status": "ok", "feed": s.SOURCES["us-cisa-kev"][1],
                                  "sha256": "a" * 64, "record_count": 1,
                                  "records": [s.record(s.CATALOG, DAY, ["CVE-2099-999999"])]}
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "bundle"
            s.write_bundle(path, DAY, sources, "local-test")
            self.assertEqual(s.verify(path), DAY)
            self.assertEqual(json.loads((path / "report.json").read_text())["source_status"], "partial_sources")
            (path / "unexpected").write_text("extra")
            with self.assertRaises(ValueError):
                s.verify(path)

    def test_canada_fallback(self):
        def download(url):
            if url == s.CANADA_INDEX:
                return b'<a href="/en/alerts-advisories/example-av99-999">Example</a>'
            raise TimeoutError()
        with patch.object(s, "download", side_effect=download):
            sources = s.collect(DAY)
        ca = sources["canada-cccs"]
        self.assertEqual(ca["status"], "ok")
        self.assertEqual(ca["feed"], s.CANADA_INDEX)
        self.assertEqual(ca["primary_error"], "TimeoutError")
        s.validate_sources(sources, DAY)

    def test_all_fixture_controls(self):
        for name in s.CASES:
            files = s.case_files(name)
            vectors = json.loads(files[f"fixtures/{name}/vectors.json"])
            self.assertTrue(all(x["workaround"] == x["expected"] for x in vectors))
            self.assertTrue(any(x["baseline"] != x["expected"] for x in vectors))


if __name__ == "__main__":
    unittest.main()
