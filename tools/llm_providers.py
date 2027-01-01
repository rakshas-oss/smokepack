"""Bounded, operator-configured LLM transports; no SDK, tools or failover."""
import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

PROVIDERS = ("openai", "compatible", "anthropic", "gemini", "ollama")
MAX_WIRE_BYTES = 256 * 1024
MAX_TOKENS = 5000
DEFAULT_BASES = {
    "openai": "https://api.openai.com/v1",
    "anthropic": "https://api.anthropic.com/v1",
    "gemini": "https://generativelanguage.googleapis.com/v1beta",
    "ollama": "http://127.0.0.1:11434/api",
}
KEY_NAMES = {"openai": "OPENAI_API_KEY", "anthropic": "ANTHROPIC_API_KEY",
             "gemini": "GEMINI_API_KEY"}


class ReviewUnavailable(ValueError):
    """An optional model review did not produce usable evidence."""


def provider_name(value=None):
    selected = value if value is not None else os.environ.get("SMOKEPACK_LLM_PROVIDER")
    if (selected is None
            and not any(os.environ.get("SMOKEPACK_LLM_" + name) for name in ("MODEL", "BASE_URL", "API_KEY"))
            and (os.environ.get("OPENAI_MODEL") or os.environ.get("OPENAI_API_KEY"))):
        selected = "openai"  # Existing explicit OpenAI environment configuration.
    if selected not in PROVIDERS:
        raise ReviewUnavailable("select --provider or SMOKEPACK_LLM_PROVIDER")
    return selected


def model_name(value, provider):
    selected = value if value is not None else os.environ.get("SMOKEPACK_LLM_MODEL")
    if selected is None and provider == "openai":
        selected = os.environ.get("OPENAI_MODEL")
    if (not isinstance(selected, str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/@+-]{0,255}", selected)
            or any(part in ("", ".", "..") for part in selected.split("/"))):
        raise ReviewUnavailable("select a valid model with --model or SMOKEPACK_LLM_MODEL")
    return selected


def endpoint_base(value):
    if (not isinstance(value, str) or len(value) > 2048
            or any(ord(c) <= 32 or ord(c) >= 127 for c in value)
            or any(c in value for c in ("?", "#", "\\", "%"))):
        raise ReviewUnavailable("invalid LLM base URL")
    try:
        parsed = urlsplit(value)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        raise ReviewUnavailable("invalid LLM base URL") from None
    if (not host or parsed.username is not None or parsed.password is not None
            or (port is not None and port == 0)
            or not re.fullmatch(r"[A-Za-z0-9._~/-]*", parsed.path)
            or any(segment in (".", "..") for segment in parsed.path.split("/"))):
        raise ReviewUnavailable("invalid LLM base URL")
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host == "localhost"
    if parsed.scheme != "https" and not (parsed.scheme == "http" and loopback):
        raise ReviewUnavailable("LLM base URL must use HTTPS or loopback HTTP")
    return value.rstrip("/")


@dataclass(frozen=True)
class Config:
    provider: str
    model: str
    base_url: str
    api_key: str = field(repr=False)


def configuration(provider=None, model=None, base_url=None):
    selected = provider_name(provider)
    model = model_name(model, selected)
    custom = base_url if base_url is not None else os.environ.get("SMOKEPACK_LLM_BASE_URL")
    if custom is not None and selected not in ("compatible", "ollama"):
        raise ReviewUnavailable("custom base URL requires compatible or ollama provider")
    if selected == "compatible" and custom is None:
        raise ReviewUnavailable("compatible provider requires --base-url or SMOKEPACK_LLM_BASE_URL")
    base = endpoint_base(custom if custom is not None else DEFAULT_BASES.get(selected))
    # Never forward a vendor's ambient API key to an operator-defined endpoint.
    key = os.environ.get("SMOKEPACK_LLM_API_KEY", "")
    if not key and selected in KEY_NAMES:
        key = os.environ.get(KEY_NAMES[selected], "")
    if selected in KEY_NAMES and not key:
        raise ReviewUnavailable("configure SMOKEPACK_LLM_API_KEY or " + KEY_NAMES[selected])
    if len(key) > 8192 or any(not 33 <= ord(c) <= 126 for c in key):
        raise ReviewUnavailable("invalid LLM API key")
    return Config(selected, model, base, key)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def post_json(url, headers, body):
    """One bounded, TLS-verified request; no redirect, proxies or ambient auth."""
    request = Request(url, data=json.dumps(body, ensure_ascii=True).encode("utf-8"),
                      headers={"Content-Type": "application/json", "Accept": "application/json",
                               **headers}, method="POST")
    opener = build_opener(ProxyHandler({}), NoRedirect())
    try:
        with opener.open(request, timeout=90) as response:
            raw = response.read(MAX_WIRE_BYTES + 1)
        if len(raw) > MAX_WIRE_BYTES:
            raise ReviewUnavailable("model response envelope exceeded limit")
        return json.loads(raw.decode("utf-8"))
    except ReviewUnavailable:
        raise
    except Exception:
        # Provider error bodies may contain prompts or credentials.
        raise ReviewUnavailable("LLM review request failed; check access, model and connectivity") from None


def request_review(config, instructions, payload, schema, transport=post_json):
    """Adapt the transport while leaving output validation to the caller."""
    provider, model, base = config.provider, config.model, config.base_url
    headers = {"Authorization": "Bearer " + config.api_key} if config.api_key else {}
    # Generic clients request plain JSON via the prompt, avoiding optional
    # response-format fields that not all compatible servers implement.
    prompt = instructions + "\nReturn only a JSON object matching this schema, without Markdown:\n" + json.dumps(schema)
    messages = [{"role": "system", "content": prompt}, {"role": "user", "content": payload}]
    if provider == "openai":
        url = base + "/responses"
        body = {"model": model, "instructions": instructions, "input": payload,
                "text": {"format": {"type": "json_schema", "name": "defensive_cve_review",
                                    "strict": True, "schema": schema}},
                "store": False, "max_output_tokens": MAX_TOKENS}
    elif provider == "compatible":
        url = base + "/chat/completions"
        body = {"model": model, "messages": messages, "stream": False, "max_tokens": MAX_TOKENS}
    elif provider == "ollama":
        url = base + "/chat"
        body = {"model": model, "messages": messages, "stream": False, "format": schema,
                "options": {"num_predict": MAX_TOKENS}}
    elif provider == "anthropic":
        url = base + "/messages"
        headers = {"x-api-key": config.api_key, "anthropic-version": "2023-06-01"}
        body = {"model": model, "system": prompt, "messages": messages[1:],
                "max_tokens": MAX_TOKENS, "stream": False}
    elif provider == "gemini":
        name = model.removeprefix("models/")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,254}", name):
            raise ReviewUnavailable("Gemini model must be a model ID")
        url = base + "/models/" + quote(name, safe="") + ":generateContent"
        headers = {"x-goog-api-key": config.api_key}
        body = {"systemInstruction": {"parts": [{"text": prompt}]},
                "contents": [{"role": "user", "parts": [{"text": payload}]}],
                "generationConfig": {"maxOutputTokens": MAX_TOKENS, "responseMimeType": "application/json",
                                     "candidateCount": 1}}
    else:
        raise ReviewUnavailable("unsupported LLM provider")
    try:
        response = transport(url, headers, body)
        return extract_text(provider, response)
    except ReviewUnavailable:
        raise
    except Exception:
        raise ReviewUnavailable("LLM review request failed; check access, model and connectivity") from None


def extract_text(provider, response):
    """Reject truncated, refused, multi-candidate or tool-call responses."""
    try:
        if not isinstance(response, dict) or response.get("error"):
            raise ValueError
        if provider == "openai":
            if response["status"] != "completed":
                raise ValueError
            parts = []
            for item in response["output"]:
                if item["type"] == "reasoning":
                    continue
                if item["type"] != "message" or item.get("role") != "assistant" or item.get("status") != "completed":
                    raise ValueError
                for part in item["content"]:
                    if part["type"] != "output_text":
                        raise ValueError
                    parts.append(part["text"])
            return "".join(parts)
        if provider == "compatible":
            choice, = response["choices"]
            message = choice["message"]
            if (choice["finish_reason"] != "stop" or message.get("role") != "assistant"
                    or message.get("tool_calls") or message.get("function_call") or message.get("refusal")):
                raise ValueError
            return message["content"]
        if provider == "ollama":
            message = response["message"]
            if (response["done"] is not True or response.get("done_reason") != "stop"
                    or message.get("role") != "assistant" or message.get("tool_calls")):
                raise ValueError
            return message["content"]
        if provider == "anthropic":
            if response["stop_reason"] != "end_turn" or response["role"] != "assistant":
                raise ValueError
            parts = []
            for part in response["content"]:
                if part["type"] in ("thinking", "redacted_thinking"):
                    continue
                if part["type"] != "text":
                    raise ValueError
                parts.append(part["text"])
            return "".join(parts)
        if provider == "gemini":
            candidate, = response["candidates"]
            if candidate["finishReason"] != "STOP":
                raise ValueError
            content = candidate["content"]
            if content.get("role") != "model":
                raise ValueError
            parts = []
            for part in content["parts"]:
                if not isinstance(part.get("text"), str) or "functionCall" in part:
                    raise ValueError
                if not part.get("thought"):
                    parts.append(part["text"])
            return "".join(parts)
    except (ValueError, TypeError, KeyError, AttributeError):
        raise ReviewUnavailable("LLM review did not complete or returned an unsupported response") from None
    raise ReviewUnavailable("unsupported LLM provider")
