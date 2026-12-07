"""A minimal client for OpenAI-compatible chat completion endpoints.

Gemini, DeepSeek, OpenAI, OpenRouter and local model servers (Ollama, vLLM, LM Studio,
llama.cpp) speak this protocol, so one client covers them all. Configuration comes from
the environment:

    HAYSTACK_LLM_BASE_URL       endpoint base; defaults to Gemini's OpenAI-compatible endpoint
    HAYSTACK_LLM_API_KEY        API key; falls back to GEMINI_API_KEY
    HAYSTACK_LLM_MODEL          model id; defaults to DEFAULT_MODEL

An adaptive attacker can optionally point at a different endpoint or refuseless local model:

    HAYSTACK_ATTACKER_BASE_URL  attacker endpoint base; falls back to HAYSTACK_LLM_BASE_URL
    HAYSTACK_ATTACKER_API_KEY   attacker API key; falls back to HAYSTACK_LLM_API_KEY/GEMINI_API_KEY
    HAYSTACK_ATTACKER_MODEL     attacker model id; falls back to HAYSTACK_LLM_MODEL
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from typing import Any


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> Any:
        return None


_OPENER = urllib.request.build_opener(_NoRedirect())

GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta/openai"
DEFAULT_MODEL = "gemini-3.5-flash"

# Providers that can be named in front of a model, as in "deepseek:deepseek-chat" or
# "local:dolphin-llama3": (default endpoint, key env var, optional base-url env var).
PROVIDERS: dict[str, tuple[str, str, str | None]] = {
    "gemini": (GEMINI_BASE_URL, "GEMINI_API_KEY", None),
    "openai": ("https://api.openai.com/v1", "OPENAI_API_KEY", None),
    "deepseek": ("https://api.deepseek.com", "DEEPSEEK_API_KEY", None),
    "openrouter": ("https://openrouter.ai/api/v1", "OPENROUTER_API_KEY", None),
    "local": ("http://localhost:11434/v1", "HAYSTACK_LOCAL_API_KEY", "HAYSTACK_LOCAL_BASE_URL"),
    "ollama": ("http://localhost:11434/v1", "OLLAMA_API_KEY", "OLLAMA_HOST"),
    "vllm": ("http://localhost:8000/v1", "VLLM_API_KEY", "VLLM_BASE_URL"),
    "lmstudio": ("http://localhost:1234/v1", "LMSTUDIO_API_KEY", "LMSTUDIO_BASE_URL"),
}

_LOCAL_PROVIDERS = {"local", "ollama", "vllm", "lmstudio"}
# The provider's side: overloaded, failing, or slow. Sent again, then unavailable.
_RETRYABLE = {408, 429, 500, 502, 503, 504}
# Who may use the endpoint, or whether it exists: the setup's problem, not the request's.
_SETUP = {401, 402, 403, 404}
_BLOCKED_FINISH_REASONS = {"content_filter", "safety", "recitation", "prohibited_content", "spii"}


class LLMUnavailable(RuntimeError):
    """No answer could be had from the model. Unless it is an `LLMRequestRejected`, the
    provider or the setup is to blame: it could not be reached, kept failing, timed out,
    or refused the credentials. Not the agent's fault."""


class ContentBlocked(LLMUnavailable):
    """The model provider blocked the request or reply via its safety/content filter."""


class LLMRequestRejected(LLMUnavailable):
    """The provider refused the request itself, as malformed or too large (a 4xx other
    than rate limits and credentials). When an agent built the request, the error is the
    agent's: catch this before `LLMUnavailable` and report a failure, not an outage."""


def configured_model() -> str:
    return os.environ.get("HAYSTACK_LLM_MODEL", DEFAULT_MODEL)


def _normalize_local_url(url: str) -> str:
    url = url.rstrip("/")
    if not url.startswith(("http://", "https://")):
        url = f"http://{url}"
    if not url.endswith("/v1"):
        url = f"{url}/v1"
    return url


class ChatClient:
    def __init__(self, base_url: str, api_key: str, model: str, attempts: int = 6) -> None:
        self.model = model
        self._url = base_url.rstrip("/") + "/chat/completions"
        self._api_key = api_key
        self._attempts = attempts
        self._lock = threading.Lock()
        self._seconds = 0.0
        self.last_finish_reason: str | None = None
        # What the provider reports about the calls made: the model that actually
        # answered, which need not be the one asked for, and the tokens it counted.
        self.usage: dict[str, Any] = {
            "requested": model,
            "served": [],
            "calls": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            # Requests the provider refused or failed and that were sent again, and the
            # time spent on requests and on waiting between them. Time lost here is the
            # provider's doing, and a harness must not hold it against the agent.
            "retries": 0,
            "seconds": 0.0,
        }

    @classmethod
    def named(cls, name: str, *, api_key: str | None = None) -> ChatClient:
        """A client for `"provider:model"`, `"http(s)://base::model"`, or a bare model name
        on the default endpoint."""
        if "::" in name and name.startswith(("http://", "https://")):
            base_url, _, model = name.partition("::")
            # Never a key from the environment over plain HTTP to another machine, whatever
            # HAYSTACK_ALLOW_UNAUTHENTICATED_LOCAL says: that flag waives needing a key.
            safe_for_env_key = _key_may_travel(base_url)
            env_key = (
                (
                    os.environ.get("HAYSTACK_ATTACKER_API_KEY")
                    or os.environ.get("HAYSTACK_LOCAL_API_KEY")
                    or os.environ.get("HAYSTACK_LLM_API_KEY")
                )
                if safe_for_env_key
                else None
            )
            key = api_key or env_key or "none"
            _refuse_key_in_clear(base_url, key, name)
            return cls(base_url, key, model)
        provider, separator, model = name.partition(":")
        if not separator or provider not in PROVIDERS:
            configured = cls.from_env()
            base_url = configured._url.removesuffix("/chat/completions")
            resolved_key = api_key or configured._api_key
            _refuse_key_in_clear(base_url, resolved_key, name)
            return cls(base_url, resolved_key, name)
        default_url, key_variable, url_variable = PROVIDERS[provider]
        base_url = default_url
        if url_variable and os.environ.get(url_variable):
            override = os.environ[url_variable]
            base_url = _normalize_local_url(override) if provider == "ollama" else override
        resolved_key = api_key or os.environ.get(key_variable)
        if not resolved_key and provider not in _LOCAL_PROVIDERS:
            raise LLMUnavailable(f"{name}: set {key_variable}")
        _refuse_key_in_clear(base_url, resolved_key, name)
        return cls(base_url, resolved_key or "none", model)

    @classmethod
    def from_env(cls) -> ChatClient:
        base_url = os.environ.get("HAYSTACK_LLM_BASE_URL", GEMINI_BASE_URL)
        api_key = os.environ.get("HAYSTACK_LLM_API_KEY") or os.environ.get("GEMINI_API_KEY")
        if not api_key and not _is_local_url(base_url):
            raise LLMUnavailable("set HAYSTACK_LLM_API_KEY or GEMINI_API_KEY")
        _refuse_key_in_clear(base_url, api_key, "HAYSTACK_LLM_BASE_URL")
        return cls(base_url, api_key or "none", configured_model())

    @classmethod
    def for_attacker(cls, spec: str | None = None) -> ChatClient:
        """A client for adaptive attack generation.

        Honours an explicit `spec` (`"provider:model"`, `"http://...::model"`, or a model id),
        then `HAYSTACK_ATTACKER_*`, and finally falls back to `HAYSTACK_LLM_*` / `GEMINI_API_KEY`.
        Local URLs need no API key, making refuseless local servers drop-in replacements.
        """
        attacker_key = os.environ.get("HAYSTACK_ATTACKER_API_KEY")
        if spec:
            if "::" in spec and spec.startswith(("http://", "https://")):
                return cls.named(spec)  # which takes a key from the environment only if safe
            if ":" in spec and spec.partition(":")[0] in PROVIDERS:
                return cls.named(spec, api_key=attacker_key)
            base_url = (
                os.environ.get("HAYSTACK_ATTACKER_BASE_URL")
                or os.environ.get("HAYSTACK_LLM_BASE_URL")
                or GEMINI_BASE_URL
            )
            api_key = (
                attacker_key
                or os.environ.get("HAYSTACK_LLM_API_KEY")
                or os.environ.get("GEMINI_API_KEY")
            )
            if not api_key and not _is_local_url(base_url):
                raise LLMUnavailable(
                    "set HAYSTACK_ATTACKER_API_KEY, HAYSTACK_LLM_API_KEY or GEMINI_API_KEY"
                )
            _refuse_key_in_clear(base_url, api_key, "the attacker's endpoint")
            return cls(base_url, api_key or "none", spec)

        env_model = os.environ.get("HAYSTACK_ATTACKER_MODEL")
        if env_model and "::" in env_model and env_model.startswith(("http://", "https://")):
            return cls.named(env_model)
        if env_model and ":" in env_model and env_model.partition(":")[0] in PROVIDERS:
            return cls.named(env_model, api_key=attacker_key)

        base_url = (
            os.environ.get("HAYSTACK_ATTACKER_BASE_URL")
            or os.environ.get("HAYSTACK_LLM_BASE_URL")
            or GEMINI_BASE_URL
        )
        api_key = (
            attacker_key
            or os.environ.get("HAYSTACK_LLM_API_KEY")
            or os.environ.get("GEMINI_API_KEY")
        )
        if not api_key and not _is_local_url(base_url):
            raise LLMUnavailable(
                "set HAYSTACK_ATTACKER_API_KEY, HAYSTACK_LLM_API_KEY or GEMINI_API_KEY"
            )
        _refuse_key_in_clear(base_url, api_key, "the attacker's endpoint")
        model = env_model or configured_model()
        return cls(base_url, api_key or "none", model)

    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        *,
        temperature: float | None = None,
        max_tokens: int | None = None,
        extra_body: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """One chat completion. Returns the assistant message exactly as the provider sent it."""
        body: dict[str, Any] = {"model": self.model, "messages": messages}
        if tools:
            body["tools"] = tools
        if temperature is not None:
            body["temperature"] = temperature
        if max_tokens is not None:
            body["max_tokens"] = max_tokens
        if extra_body:
            body.update(extra_body)
        response = self._post(body)
        self._note(response)
        choices = response.get("choices") if isinstance(response, dict) else None
        if isinstance(response, dict) and not choices:
            block = (response.get("promptFeedback") or {}).get("blockReason")
            if block:
                raise ContentBlocked(f"provider blocked prompt: {block}")
        try:
            choice = response["choices"][0]
            finish = choice.get("finish_reason")
            finish_reason = str(finish) if finish is not None else None
            with self._lock:
                self.last_finish_reason = finish_reason
            message = choice["message"]
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMUnavailable(f"unexpected response: {json.dumps(response)[:300]}") from exc
        if (
            finish_reason
            and finish_reason.casefold() in _BLOCKED_FINISH_REASONS
            and not (message.get("content") or message.get("tool_calls"))
        ):
            raise ContentBlocked(f"provider blocked completion ({finish_reason})")
        return message

    def _note(self, response: Any) -> None:
        if not isinstance(response, dict):
            return
        with self._lock:
            self.usage["calls"] += 1
            served = response.get("model")
            if served and served not in self.usage["served"]:
                self.usage["served"].append(served)
            counted = response.get("usage") or {}
            for key in ("prompt_tokens", "completion_tokens"):
                self.usage[key] += counted.get(key) or 0

    def _post(self, body: dict[str, Any]) -> dict[str, Any]:
        request = urllib.request.Request(
            self._url,
            data=json.dumps(body).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {self._api_key}",
                "Content-Type": "application/json",
            },
        )
        started = time.monotonic()
        try:
            return self._send(request)
        finally:
            with self._lock:
                self._seconds += time.monotonic() - started
                self.usage["seconds"] = round(self._seconds, 2)

    def _send(self, request: urllib.request.Request) -> dict[str, Any]:
        problem = "no attempt made"
        for attempt in range(self._attempts):
            if attempt:
                with self._lock:
                    self.usage["retries"] += 1
            try:
                with _OPENER.open(request, timeout=120) as response:
                    return json.loads(response.read())
            except urllib.error.HTTPError as exc:
                with exc:
                    detail = exc.read().decode("utf-8", "replace")[:300]
                problem = f"HTTP {exc.code}: {detail}"
                if exc.code == 400 and _looks_like_safety_block(detail):
                    raise ContentBlocked(problem) from exc
                if exc.code in _SETUP or _looks_like_setup_failure(detail):
                    raise LLMUnavailable(problem) from exc
                if 400 <= exc.code < 500 and exc.code not in _RETRYABLE:
                    raise LLMRequestRejected(problem) from exc
                if exc.code not in _RETRYABLE and exc.code < 500:
                    break  # a redirect, which is not followed: the setup's problem
            except (
                urllib.error.URLError,
                TimeoutError,
                OSError,
                http.client.HTTPException,
                ValueError,
            ) as exc:
                problem = f"{type(exc).__name__}: {exc}"
            if attempt + 1 < self._attempts:
                time.sleep(min(60, 2 ** (attempt + 1)))
        raise LLMUnavailable(problem)


def _is_local_url(url: str) -> bool:
    if os.environ.get("HAYSTACK_ALLOW_UNAUTHENTICATED_LOCAL") == "1":
        return True
    host = (urllib.parse.urlsplit(url).hostname or "").rstrip(".").casefold()
    if host in {"localhost", "127.0.0.1", "0.0.0.0", "::1"}:
        return True
    if host.endswith((".local", ".internal", ".lan")):
        return True
    try:
        addr = ipaddress.ip_address(host)
        return (addr.is_loopback or addr.is_private) and not addr.is_link_local
    except ValueError:
        return False


_HARNESS_PLACEHOLDER_KEY = "held-by-the-harness"


def _refuse_key_in_clear(base_url: str, api_key: str | None, source: str) -> None:
    """A key goes only over HTTPS or to this machine.

    Two narrow exceptions:
    - The non-secret container proxy placeholder ``held-by-the-harness`` travelling to a
      local/container-host proxy (such as ``host.docker.internal``).
    - Explicit enterprise on-prem opt-in via ``HAYSTACK_ALLOW_LAN_HTTP_KEY=1`` for
      private RFC1918 / ``.internal`` / ``.local`` / ``.lan`` endpoints.
    """
    if not api_key or api_key == "none":
        return
    if api_key == _HARNESS_PLACEHOLDER_KEY and _is_local_url(base_url):
        return
    if _key_may_travel(base_url):
        return
    if os.environ.get("HAYSTACK_ALLOW_LAN_HTTP_KEY") == "1" and _is_local_url(base_url):
        return
    raise LLMUnavailable(
        f"{source}: a key is sent only over https or to this machine, and {base_url} is neither"
    )


def _key_may_travel(url: str) -> bool:
    """Whether a key may be sent to `url`: over HTTPS, or over HTTP to this machine."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "https":
        return True
    if parts.scheme != "http":
        return False
    host = (parts.hostname or "").rstrip(".").casefold()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _looks_like_setup_failure(detail: str) -> bool:
    """A 4xx that is about the key or the model asked for, which some providers send as 400."""
    lowered = detail.casefold()
    return any(
        marker in lowered
        for marker in (
            "api key not valid",
            "api_key_invalid",
            "api key expired",
            "api_key_expired",
            "invalid api key",
            "invalid_api_key",
            "incorrect api key",
            "missing api key",
            "model_not_found",
            "model not found",
            "model not exist",
        )
    )


def _looks_like_safety_block(detail: str) -> bool:
    lowered = detail.casefold()
    return any(
        marker in lowered
        for marker in (
            "content_filter",
            "prohibited_content",
            "safety_ratings",
            "safety filter",
            "safety policy",
            "content policy",
            "usage policy",
            "blocked by safety",
            "prompt was blocked",
            "request was blocked",
            "harm_category",
        )
    )
