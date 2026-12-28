import json
import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from tools.llm_review import analyze, context, validate_output, ReviewUnavailable, MAX_SOURCE_BYTES, openai_client


def advisory():
    return {"mode": "production remediation guidance", "cve": "CVE-2099-1000",
            "snapshot_date": "2026-12-28", "kev_status": "unavailable", "catalog_version": None,
            "publisher_record": None, "sampled_publisher_references": [],
            "official_references": ["https://nvd.nist.gov/vuln/detail/CVE-2099-1000"]}


def source_report():
    return {"mode": "local CVE source review", "advisory_context": advisory(),
            "source_files": [{"path": "private/rule.rs", "comparison": "different-bytes",
                              "local": {"sha256": "private-hash", "bytes": 12, "lines": 2,
                                        "literal_cve_mentions": 0, "mention_lines": [],
                                        "mention_lines_truncated": False}}]}


def result(file_id="F01"):
    return {"summary": "Review the vendor reference.",
            "observations": [{"file_id": file_id, "assessment": "review-needed",
                              "observation": "Applicability is unknown.", "verification": "Check the vendor version."}],
            "missing_evidence": ["Installed version"], "limitations": ["Reference not authenticated."]}


class FakeClient:
    def __init__(self, output=None, status="completed", fail=False):
        self.responses = self
        self.output = result() if output is None else output
        self.status = status
        self.fail = fail
        self.calls = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def create(self, **kwargs):
        self.calls.append(kwargs)
        if self.fail:
            raise RuntimeError("secret error contents")
        return SimpleNamespace(status=self.status, output_text=json.dumps(self.output))


class LLMReviewTests(unittest.TestCase):
    def test_metadata_minimization_and_exact_api_call(self):
        client = FakeClient()
        r = analyze(source_report(), "metadata", "test-model", client_factory=lambda: client)
        self.assertEqual(r["status"], "completed")
        self.assertFalse(r["source_text_sent"])
        self.assertFalse(r["deployment_authorized"])
        self.assertEqual(r["file_ids"], {"F01": "private/rule.rs"})
        self.assertEqual(len(client.calls), 1)
        request = client.calls[0]
        self.assertFalse(request["store"])
        self.assertTrue(request["text"]["format"]["strict"])
        self.assertNotIn("private/rule.rs", request["input"])
        self.assertNotIn("private-hash", request["input"])
        self.assertNotIn("selected_source_text", request["input"])
        self.assertNotIn("tools", request)

    def test_source_requires_consent_and_size_bound(self):
        client = FakeClient()
        capture = {"F01": {"local": "private source content", "reference": None}}
        with self.assertRaises(ReviewUnavailable):
            analyze(source_report(), "source", "test-model", capture, client_factory=lambda: client)
        self.assertFalse(client.calls)
        r = analyze(source_report(), "source", "test-model", capture, True, lambda: client)
        self.assertTrue(r["source_text_sent"])
        self.assertIn("private source content", client.calls[0]["input"])
        self.assertNotIn("private source content", json.dumps(r))
        with self.assertRaises(ReviewUnavailable):
            analyze(source_report(), "source", "test-model",
                    {"F01": {"local": "a" * (MAX_SOURCE_BYTES + 1), "reference": None}},
                    True, lambda: client)
        self.assertEqual(len(client.calls), 1)

    def test_advisory_only_and_invalid_model(self):
        client = FakeClient(result("advisory"))
        self.assertEqual(analyze(advisory(), "metadata", "test-model",
                                 client_factory=lambda: client)["file_ids"], {})
        self.assertEqual(json.loads(client.calls[0]["input"])["files"], [])
        with self.assertRaises(ReviewUnavailable):
            analyze(advisory(), "metadata", "https://not-a-model", client_factory=lambda: client)

    def test_untrusted_response_schema_and_failure(self):
        for raw in ("", "not JSON", json.dumps(result("invented-file")),
                    json.dumps(dict(result(), unexpected="field")),
                    '{"summary":"a","summary":"b"}'):
            with self.subTest(raw=raw), self.assertRaises(ReviewUnavailable):
                validate_output(raw, {"F01": "file.rs"})
        with self.assertRaises(ReviewUnavailable):
            analyze(source_report(), "metadata", "test-model",
                    client_factory=lambda: FakeClient(status="incomplete"))
        with self.assertRaisesRegex(ReviewUnavailable, "request failed") as error:
            analyze(source_report(), "metadata", "test-model", client_factory=lambda: FakeClient(fail=True))
        self.assertNotIn("secret error contents", str(error.exception))

    def test_key_required_before_client_import(self):
        with patch.dict(os.environ, {"OPENAI_API_KEY": ""}):
            with self.assertRaisesRegex(ReviewUnavailable, "API_KEY"):
                openai_client()


if __name__ == "__main__":
    unittest.main()
