import io
import json
import os
import sys
import unittest
from unittest.mock import patch
from contextlib import redirect_stdout, redirect_stderr

from tools.llm_review import analyze, validate_output, ReviewUnavailable, MAX_SOURCE_BYTES
from tools.llm_providers import configuration, provider_name, post_json, MAX_WIRE_BYTES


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


def envelope(provider, raw):
    if provider == "openai":
        return {"status": "completed", "output": [
            {"type": "message", "role": "assistant", "status": "completed",
             "content": [{"type": "output_text", "text": raw}]}]}
    if provider == "compatible":
        return {"choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": raw}}]}
    if provider == "anthropic":
        return {"stop_reason": "end_turn", "role": "assistant", "content": [{"type": "text", "text": raw}]}
    if provider == "gemini":
        return {"candidates": [{"finishReason": "STOP", "content": {"role": "model", "parts": [{"text": raw}]}}]}
    if provider == "ollama":
        return {"done": True, "done_reason": "stop", "message": {"role": "assistant", "content": raw}}
    raise AssertionError(provider)


class FakeTransport:
    def __init__(self, provider="openai", output=None, response=None, fail=False):
        self.provider = provider
        self.output = result() if output is None else output
        self.response = response
        self.fail = fail
        self.calls = []

    def __call__(self, url, headers, body):
        self.calls.append((url, headers, body))
        if self.fail:
            raise RuntimeError("secret error contents")
        if self.response is not None:
            return self.response
        return envelope(self.provider, json.dumps(self.output))


class LLMReviewTests(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, {"SMOKEPACK_LLM_API_KEY": "test-token"}, clear=True)
        env.start()
        self.addCleanup(env.stop)

    def test_metadata_minimization_and_exact_openai_call(self):
        transport = FakeTransport()
        r = analyze(source_report(), "metadata", "test-model", provider="openai", transport=transport)
        self.assertEqual(r["status"], "completed")
        self.assertEqual(r["provider"], "openai")
        self.assertFalse(r["source_text_sent"])
        self.assertFalse(r["deployment_authorized"])
        self.assertEqual(r["file_ids"], {"F01": "private/rule.rs"})
        self.assertEqual(len(transport.calls), 1)
        url, headers, request = transport.calls[0]
        self.assertEqual(url, "https://api.openai.com/v1/responses")
        self.assertEqual(headers, {"Authorization": "Bearer test-token"})
        self.assertFalse(request["store"])
        self.assertTrue(request["text"]["format"]["strict"])
        self.assertNotIn("private/rule.rs", request["input"])
        self.assertNotIn("private-hash", request["input"])
        self.assertNotIn("selected_source_text", request["input"])
        self.assertNotIn("tools", request)

    def test_all_provider_adapters_and_metadata_boundary(self):
        cases = [
            ("compatible", "org/model:tag", "https://gateway.example/v1",
             "https://gateway.example/v1/chat/completions", "Authorization", "Bearer test-token"),
            ("ollama", "model:tag", None, "http://127.0.0.1:11434/api/chat", "Authorization", "Bearer test-token"),
            ("anthropic", "claude-model", None, "https://api.anthropic.com/v1/messages", "x-api-key", "test-token"),
            ("gemini", "models/gemini-model", None,
             "https://generativelanguage.googleapis.com/v1beta/models/gemini-model:generateContent",
             "x-goog-api-key", "test-token"),
        ]
        for provider, model, base, expected, header, key in cases:
            with self.subTest(provider=provider):
                transport = FakeTransport(provider)
                r = analyze(source_report(), "metadata", model, provider=provider, base_url=base,
                            transport=transport)
                self.assertEqual(r["provider"], provider)
                self.assertEqual(r["requested_model"], model)
                self.assertFalse(r["deployment_authorized"])
                self.assertEqual(len(transport.calls), 1)
                url, headers, body = transport.calls[0]
                self.assertEqual(url, expected)
                self.assertEqual(headers[header], key)
                serialized = json.dumps(body)
                self.assertIn("defensive", serialized)
                for forbidden in ("private/rule.rs", "private-hash", "selected_source_text", "test-token"):
                    self.assertNotIn(forbidden, serialized)
                self.assertNotIn("tools", body)

    def test_source_requires_consent_and_size_bound_all_providers(self):
        capture = {"F01": {"local": "private source content", "reference": None}}
        for provider in ("openai", "compatible", "ollama", "anthropic", "gemini"):
            with self.subTest(provider=provider):
                transport = FakeTransport(provider)
                opts = {"provider": provider, "transport": transport}
                if provider == "compatible":
                    opts["base_url"] = "http://localhost:8080/v1"
                with self.assertRaises(ReviewUnavailable):
                    analyze(source_report(), "source", "test-model", capture, **opts)
                self.assertFalse(transport.calls)
                r = analyze(source_report(), "source", "test-model", capture, True, **opts)
                self.assertTrue(r["source_text_sent"])
                self.assertIn("private source content", json.dumps(transport.calls[0][2]))
                self.assertNotIn("private source content", json.dumps(r))
                with self.assertRaises(ReviewUnavailable):
                    analyze(source_report(), "source", "test-model",
                            {"F01": {"local": "a" * (MAX_SOURCE_BYTES + 1), "reference": None}}, True, **opts)
                self.assertEqual(len(transport.calls), 1)

    def test_advisory_only_and_invalid_model(self):
        transport = FakeTransport(output=result("advisory"))
        self.assertEqual(analyze(advisory(), "metadata", "test-model",
                                 provider="openai", transport=transport)["file_ids"], {})
        self.assertEqual(json.loads(transport.calls[0][2]["input"])["files"], [])
        for model in ("https://not-a-model", "../model", "", "space model"):
            with self.assertRaises(ReviewUnavailable):
                analyze(advisory(), "metadata", model, provider="openai", transport=transport)
        self.assertEqual(len(transport.calls), 1)

    def test_untrusted_response_schema_and_failure(self):
        for raw in ("", "not JSON", json.dumps(result("invented-file")),
                    json.dumps(dict(result(), unexpected="field")),
                    '{"summary":"a","summary":"b"}', json.dumps(dict(result(), summary="\ud800"))):
            with self.subTest(raw=raw), self.assertRaises(ReviewUnavailable):
                validate_output(raw, {"F01": "file.rs"})
        for provider, response in (
                ("openai", {"status": "incomplete"}),
                ("compatible", {"choices": [{"finish_reason": "length"}]}),
                ("compatible", {"choices": [{"finish_reason": "stop", "message": {
                    "role": "assistant", "content": json.dumps(result()), "tool_calls": [{}]}}]}),
                ("anthropic", {"stop_reason": "max_tokens"}),
                ("gemini", {"candidates": [{"finishReason": "SAFETY"}]}),
                ("ollama", {"done": False})):
            with self.subTest(provider=provider), self.assertRaises(ReviewUnavailable):
                analyze(source_report(), "metadata", "test-model", provider=provider,
                        base_url="https://example.invalid/v1" if provider == "compatible" else None,
                        transport=FakeTransport(provider, response=response))
        with self.assertRaisesRegex(ReviewUnavailable, "request failed") as error:
            analyze(source_report(), "metadata", "test-model", provider="openai",
                    transport=FakeTransport(fail=True))
        self.assertNotIn("secret error contents", str(error.exception))

    def test_configuration_explicit_and_no_vendor_key_leakage(self):
        with patch.dict(os.environ, {"OPENAI_API_KEY": "old-token", "OPENAI_MODEL": "legacy"}, clear=True):
            self.assertEqual(provider_name(), "openai")
            self.assertEqual(configuration().model, "legacy")
            self.assertEqual(configuration().api_key, "old-token")
            custom = configuration("compatible", "org/model", "https://gateway.example/v1")
            self.assertEqual(custom.api_key, "")
            self.assertEqual(configuration("ollama", "local").api_key, "")
            with self.assertRaises(ReviewUnavailable):
                configuration("openai", "test-model", "https://gateway.example/v1")
            with self.assertRaises(ReviewUnavailable):
                configuration("anthropic", "test-model")
        with patch.dict(os.environ, {"SMOKEPACK_LLM_MODEL": "model", "OPENAI_API_KEY": "old-token"}, clear=True):
            with self.assertRaises(ReviewUnavailable):
                provider_name()
        with patch.dict(os.environ, {"SMOKEPACK_LLM_PROVIDER": "ollama", "SMOKEPACK_LLM_MODEL": "local"}, clear=True):
            self.assertEqual(configuration().api_key, "")
            self.assertEqual(configuration().provider, "ollama")
        for url in ("http://example.com/v1", "file:///tmp/api", "https://user:pass@example.com/v1",
                    "https://example.com/v1?a=b", "https://example.com:bad/v1", "https://example.com/v1/../other",
                    "https://example.com/v1#fragment"):
            with self.subTest(url=url), self.assertRaises(ReviewUnavailable):
                configuration("compatible", "model", url)
        with self.assertRaises(ReviewUnavailable):
            configuration("compatible", "model")
        self.assertEqual(configuration("compatible", "org/model", "http://[::1]:8000/v1/").base_url,
                         "http://[::1]:8000/v1")

    def test_guidance_cli_routes_only_explicit_opt_in(self):
        from tools import guidance
        args = ["guidance.py", "remediation", "archive", "--cve", "CVE-2099-1000"]
        with patch.object(guidance, "remediation", return_value=advisory()), (
            patch.object(guidance, "analyze", return_value={"status": "completed"})
        ) as review, redirect_stdout(io.StringIO()):
            with patch.object(sys, "argv", args):
                guidance.main()
            review.assert_not_called()
            with patch.object(sys, "argv", args + ["--llm", "metadata", "--provider", "compatible",
                                                   "--model", "org/model", "--base-url", "http://localhost:8000/v1"]):
                guidance.main()
            self.assertEqual(review.call_args.kwargs, {"provider": "compatible", "base_url": "http://localhost:8000/v1"})
            self.assertEqual(review.call_args.args[2], "org/model")
            review.side_effect = ReviewUnavailable("model unavailable")
            with patch.object(sys, "argv", args + ["--llm", "metadata", "--provider", "ollama",
                                                   "--model", "local"]), redirect_stdout(io.StringIO()) as out:
                with self.assertRaises(SystemExit) as error:
                    guidance.main()
            self.assertEqual(error.exception.code, 1)
            output = json.loads(out.getvalue())
            self.assertEqual(output["cve"], "CVE-2099-1000")
            self.assertEqual(output["llm_review"]["provider"], "ollama")
            self.assertEqual(output["llm_review"]["status"], "unavailable")
            with patch.object(sys, "argv", args + ["--provider", "ollama"]), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    guidance.main()

    def test_wire_response_bound_and_credential_safe_errors(self):
        with patch("tools.llm_providers.build_opener") as builder:
            opener = builder.return_value
            response = opener.open.return_value.__enter__.return_value
            response.read.return_value = b"x" * (MAX_WIRE_BYTES + 1)
            with self.assertRaisesRegex(ReviewUnavailable, "exceeded limit"):
                post_json("https://example.invalid/v1/chat/completions", {}, {})
            response.read.assert_called_once_with(MAX_WIRE_BYTES + 1)
            opener.open.side_effect = RuntimeError("private prompt and key")
            with self.assertRaisesRegex(ReviewUnavailable, "request failed") as error:
                post_json("https://example.invalid/v1/chat/completions", {}, {})
            self.assertNotIn("private prompt", str(error.exception))


if __name__ == "__main__":
    unittest.main()
